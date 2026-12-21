//! Decompression library for the AZO format.
//!
//! AZO is an LZ77 variant with arithmetic coding, adaptive probability models,
//! and an optional x86 CALL/JMP address filter. The entry point is
//! [`extract_azo`]; see its docs for the streaming and bomb-limit parameters.

pub(crate) mod crc;
pub(crate) mod match_code;
pub(crate) mod model;
pub(crate) mod range;
pub(crate) mod recent;
pub(crate) mod table;
pub mod x86;

use std::fmt;
use std::io::{self, Cursor, Read, Write};

use self::match_code::MatchCode;
use self::model::BoolState;
use self::model::PredictProb;
use self::range::RangeDecoder;

/// Errors returned by [`extract_azo`].
#[derive(Debug)]
#[non_exhaustive]
pub enum AzoError {
    /// An I/O error while reading the stream or writing the output.
    Io(std::io::Error),
    /// The stream is malformed, unsupported, or exceeds a safety limit.
    Failed(String),
}

impl fmt::Display for AzoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Failed(e) => write!(f, "AZO error: {e}"),
        }
    }
}

impl std::error::Error for AzoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Failed(_) => None,
        }
    }
}

impl From<std::io::Error> for AzoError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Decryption callback type. Called with a mutable slice to decrypt in place.
pub type DecryptFn<'a> = &'a mut dyn FnMut(&mut [u8]);

/// Safety ceiling on a single decompressed block. `blockSize` is an untrusted
/// u32 from the stream (up to 4 GiB) with no maximum defined by the format, so
/// a crafted block could otherwise force a multi-gigabyte allocation. Only one
/// block buffer is live at a time, so this also bounds peak memory.
const MAX_BLOCK_SIZE: usize = 256 * 1024 * 1024;

/// Decompress an in-memory AZO stream into a `Vec<u8>`.
///
/// `max_output` bounds the total number of decompressed bytes across all
/// blocks; pass `None` to allow any output up to the per-block safety ceiling.
///
/// # Examples
///
/// ```
/// // Minimal valid AZO stream: version 0x31, flags 0x00, terminal block (12 zero bytes).
/// let stream = [0x31, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// let output = libazo::decompress(&stream, Some(1024)).unwrap();
/// assert!(output.is_empty());
/// ```
pub fn decompress(input: &[u8], max_output: Option<u64>) -> Result<Vec<u8>, AzoError> {
    let mut out = Vec::new();
    extract_azo(
        &mut Cursor::new(input),
        &mut out,
        input.len() as u64,
        max_output,
        None,
    )?;
    Ok(out)
}

fn read_stream_exact<R: Read>(
    reader: &mut R,
    remaining: &mut u64,
    buf: &mut [u8],
    decrypt: &mut Option<DecryptFn<'_>>,
) -> Result<(), AzoError> {
    let want = buf.len() as u64;
    if want > *remaining {
        return Err(AzoError::Failed("truncated AZO stream".into()));
    }
    reader.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            AzoError::Failed("truncated AZO stream".into())
        } else {
            AzoError::Io(e)
        }
    })?;
    *remaining -= want;
    if let Some(f) = decrypt.as_mut() {
        f(buf);
    }
    Ok(())
}

/// Extract an AZO compressed stream.
///
/// Reads `compressed_size` bytes from `reader`, optionally decrypts them
/// with `decrypt`, decompresses, and writes output to `writer`.
/// Returns the CRC32 of the decompressed data.
///
/// `max_output` bounds the total number of decompressed bytes across all
/// blocks. Pass the expected uncompressed size to reject decompression bombs
/// early; `None` disables the check (unbounded output).
pub fn extract_azo<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    compressed_size: u64,
    max_output: Option<u64>,
    mut decrypt: Option<DecryptFn<'_>>,
) -> Result<u32, AzoError> {
    if compressed_size < 2 {
        return Err(AzoError::Failed("data too short".into()));
    }

    let mut remaining = compressed_size;
    let mut stream_hdr = [0u8; 2];
    read_stream_exact(reader, &mut remaining, &mut stream_hdr, &mut decrypt)?;

    let version = stream_hdr[0];
    let flags = stream_hdr[1];
    if version != 0x31 {
        return Err(AzoError::Failed(format!(
            "unsupported AZO version: {version}"
        )));
    }
    let x86_filter_enabled = flags & 0x01 != 0;

    let mut hasher = crc::Crc32::new();
    let mut total_output: u64 = 0;

    loop {
        if remaining < 12 {
            return Err(AzoError::Failed("truncated block header".into()));
        }
        let mut hdr = [0u8; 12];
        read_stream_exact(reader, &mut remaining, &mut hdr, &mut decrypt)?;

        let block_size = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
        let compress_size = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        let check_value = u32::from_be_bytes(hdr[8..12].try_into().unwrap());

        if (block_size ^ compress_size) != check_value {
            return Err(AzoError::Failed("block check value mismatch".into()));
        }

        // Terminal block: both sizes zero.
        if block_size == 0 && compress_size == 0 {
            break;
        }

        // A non-terminal block must produce output and be backed by data;
        // otherwise `decompress_block` would index an empty buffer, or a 1-byte
        // block could be inflated into a huge one (decompression bomb).
        if block_size == 0 {
            return Err(AzoError::Failed("zero block size".into()));
        }
        if compress_size == 0 {
            return Err(AzoError::Failed("zero compressed size".into()));
        }

        if block_size as usize > MAX_BLOCK_SIZE {
            return Err(AzoError::Failed(format!(
                "block size {block_size} exceeds limit"
            )));
        }

        if let Some(max) = max_output {
            total_output = total_output
                .checked_add(block_size as u64)
                .filter(|&t| t <= max)
                .ok_or_else(|| AzoError::Failed("output exceeds max_output".into()))?;
        }

        if compress_size as u64 > remaining {
            return Err(AzoError::Failed("truncated block data".into()));
        }

        // Grow from bytes actually read rather than pre-allocating untrusted
        // `compress_size` upfront.
        let mut block_data = Vec::new();
        let read = reader
            .by_ref()
            .take(compress_size as u64)
            .read_to_end(&mut block_data)?;
        if read as u64 != compress_size as u64 {
            return Err(AzoError::Failed("truncated block data".into()));
        }
        remaining -= compress_size as u64;
        if let Some(f) = decrypt.as_mut() {
            f(&mut block_data);
        }

        let mut output = if compress_size == block_size {
            block_data
        } else {
            decompress_block(&block_data, block_size as usize)?
        };

        if x86_filter_enabled {
            x86::x86_filter(&mut output);
        }

        hasher.update(&output);
        writer.write_all(&output)?;
    }

    // Ensure the reader actually provides any declared remaining stream bytes
    // (preserving strict `compressed_size` accounting without buffering them).
    if remaining > 0 {
        let mut tail_buf = [0u8; 4096];
        while remaining > 0 {
            let chunk = remaining.min(tail_buf.len() as u64) as usize;
            read_stream_exact(reader, &mut remaining, &mut tail_buf[..chunk], &mut decrypt)?;
        }
    }

    Ok(hasher.finalize())
}

fn decompress_block(data: &[u8], block_size: usize) -> Result<Vec<u8>, AzoError> {
    let mut entropy = RangeDecoder::new(data);
    entropy.initialize();

    // Avoid pre-allocating up to MAX_BLOCK_SIZE for tiny crafted payloads; grow
    // as symbols are decoded so an invalid/EOF-spinning stream fails cheaply.
    let initial_cap = block_size.min(data.len().saturating_mul(16).max(4096));
    let mut buf = Vec::with_capacity(initial_cap);

    let mut alpha = PredictProb::new(256, 256, 5);
    let mut match_flag = BoolState::new(8);
    let mut match_code = MatchCode::new();

    buf.push(alpha.decode(&mut entropy, 0) as u8);

    while buf.len() < block_size {
        if entropy.eof_exceeded() {
            return Err(AzoError::Failed(
                "unexpected end of compressed block".into(),
            ));
        }

        let i = buf.len();
        if match_flag.decode(&mut entropy) == 0 {
            let context = buf[i - 1] as usize;
            buf.push(alpha.decode(&mut entropy, context) as u8);
        } else {
            let (distance, length) = match_code.decode(&mut entropy, i as u32);

            if distance == 0 || distance as usize > i {
                return Err(AzoError::Failed(format!(
                    "invalid match: distance={distance}, pos={i}"
                )));
            }
            if length == 0 || length as usize > block_size - i {
                return Err(AzoError::Failed(format!(
                    "invalid match: length={length}, pos={i}, block_size={block_size}"
                )));
            }

            let src_start = i - distance as usize;
            buf.reserve(length as usize);
            for j in 0..length as usize {
                let b = buf[src_start + j];
                buf.push(b);
            }
        }
    }

    if entropy.eof_exceeded() {
        return Err(AzoError::Failed(
            "unexpected end of compressed block".into(),
        ));
    }

    if !entropy.fully_consumed() {
        return Err(AzoError::Failed(
            "trailing bytes in compressed block".into(),
        ));
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run(stream: &[u8]) -> Result<u32, AzoError> {
        let mut out = Vec::new();
        extract_azo(
            &mut Cursor::new(stream),
            &mut out,
            stream.len() as u64,
            None,
            None,
        )
    }

    /// Build a valid stream header plus one block header with the given sizes.
    fn block_stream(block_size: u32, compress_size: u32, data: &[u8]) -> Vec<u8> {
        let mut s = vec![0x31, 0x00];
        s.extend_from_slice(&block_size.to_be_bytes());
        s.extend_from_slice(&compress_size.to_be_bytes());
        s.extend_from_slice(&(block_size ^ compress_size).to_be_bytes());
        s.extend_from_slice(data);
        s
    }

    #[test]
    fn rejects_oversized_block() {
        // version, flags, then a block declaring blockSize = 0xFFFFFFFF.
        let mut s = vec![0x31, 0x00];
        s.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // blockSize
        s.extend_from_slice(&1u32.to_be_bytes()); // compressSize
        s.extend_from_slice(&0xFFFF_FFFEu32.to_be_bytes()); // check = bs ^ cs
        s.push(0x00); // one byte of block data
        assert!(matches!(run(&s), Err(AzoError::Failed(_))));
    }

    #[test]
    fn rejects_zero_block_size() {
        // Regression: block_size=0 with compress_size!=0 must not reach the
        // empty-buffer `buf[0]` write (previously an index-out-of-bounds panic).
        let s = block_stream(0, 1, &[0x00]);
        assert!(matches!(run(&s), Err(AzoError::Failed(_))));
    }

    #[test]
    fn rejects_zero_compress_size() {
        // Regression: compress_size=0 with block_size!=0 is a bomb backing.
        let s = block_stream(256, 0, &[]);
        assert!(matches!(run(&s), Err(AzoError::Failed(_))));
    }

    #[test]
    fn enforces_max_output() {
        // A block declaring 256 bytes of output rejected under a 100-byte cap.
        let s = block_stream(256, 4, &[0x00; 4]);
        let mut out = Vec::new();
        let r = extract_azo(
            &mut Cursor::new(&s),
            &mut out,
            s.len() as u64,
            Some(100),
            None,
        );
        assert!(matches!(r, Err(AzoError::Failed(_))));
    }

    #[test]
    fn rejects_truncated_stream() {
        // Claim more bytes than the reader can provide.
        let mut out = Vec::new();
        let data = [0x31u8, 0x00];
        let r = extract_azo(&mut Cursor::new(&data[..]), &mut out, 100, None, None);
        assert!(matches!(r, Err(AzoError::Failed(_))));
    }

    #[test]
    fn rejects_match_length_overshoot() {
        // block_size = 2, payload = [0xFF; 5]:
        // decodes buf[0] = 0xFF, then match_flag = 1, reuse = 1,
        // match_recent_flag = 1, slot = 1 => distance = 1, length = 3.
        // At pos = 1 with block_size = 2, length = 3 overshoots the block.
        let mut s = block_stream(2, 5, &[0xFF; 5]);
        s.extend_from_slice(&[0u8; 12]); // terminal block
        let r = run(&s);
        assert!(
            matches!(&r, Err(AzoError::Failed(msg)) if msg.contains("invalid match: length=")),
            "expected invalid match length error, got: {r:?}"
        );
    }

    #[test]
    fn rejects_15byte_256mib_eof_spin_quickly() {
        // 15-byte crafted stream declaring block_size = 256 MiB, compress_size = 1.
        // Must reject via EOF overread guard without allocating 256 MiB or spinning.
        let s = block_stream(MAX_BLOCK_SIZE as u32, 1, &[0x00]);
        let start = std::time::Instant::now();
        let r = run(&s);
        assert!(matches!(r, Err(AzoError::Failed(_))));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "EOF spin guard took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn rejects_max_output_before_reading_large_payload() {
        // Stream declares compressed_size = 1 GiB backed by an infinite zero
        // reader, with block_size = 256 > max_output = 100. Must reject on the
        // 12-byte block header without buffering the payload.
        struct HeaderThenZeros {
            header: Vec<u8>,
            pos: usize,
        }
        impl Read for HeaderThenZeros {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos < self.header.len() {
                    let n = (self.header.len() - self.pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.header[self.pos..self.pos + n]);
                    self.pos += n;
                    Ok(n)
                } else {
                    buf.fill(0);
                    Ok(buf.len())
                }
            }
        }
        let header = block_stream(256, 1024 * 1024, &[]);
        let mut reader = HeaderThenZeros { header, pos: 0 };
        let mut out = Vec::new();
        let r = extract_azo(&mut reader, &mut out, 1 << 30, Some(100), None);
        assert!(matches!(r, Err(AzoError::Failed(msg)) if msg.contains("max_output")));
    }

    #[test]
    fn rejects_bad_terminal_check_value() {
        let mut s = vec![0x31, 0x00];
        s.extend_from_slice(&0u32.to_be_bytes());
        s.extend_from_slice(&0u32.to_be_bytes());
        s.extend_from_slice(&1u32.to_be_bytes()); // bad check_value
        assert!(matches!(run(&s), Err(AzoError::Failed(_))));
    }

    #[test]
    fn decompress_helper_works() {
        let terminal = [0x31, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(decompress(&terminal, Some(0)).unwrap(), b"");
    }
}
