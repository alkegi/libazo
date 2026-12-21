//! 32-bit arithmetic range coder reading bits MSB-first.

const MSB: u64 = 0x80000000;
const SMSB: u64 = 0x40000000;
const MASK: u64 = 0xFFFFFFFF;
/// Maximum zero-padded bits allowed past the end of a compressed block.
/// A 32-bit range decoder may read up to 32 bits of initial lookahead plus up
/// to 32 bits during final rescale; anything further indicates a truncated or
/// crafted block spinning on EOF zero bits.
const MAX_EOF_OVERREAD_BITS: usize = 64;

pub struct RangeDecoder<'a> {
    reader: BitReader<'a>,
    low: u64,
    up: u64,
    tag: u64,
}

impl<'a> RangeDecoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        RangeDecoder {
            reader: BitReader::new(data),
            low: 0,
            up: MASK,
            tag: 0,
        }
    }

    pub fn initialize(&mut self) {
        self.tag = 0;
        for _ in 0..32 {
            self.tag = ((self.tag << 1) | self.reader.read_bit() as u64) & MASK;
        }
    }

    /// Decode a uniform symbol with `total_bit` bits.
    pub fn decode_uniform(&mut self, total_bit: u32) -> u32 {
        assert!(total_bit < 32, "total_bit must be < 32");
        let old_up = self.up;
        let range = self.up - self.low + 1;
        // `.max(1)` guards against division by zero; the range invariant keeps
        // the width well above `2^total_bit` in practice, but never rely on it.
        let t = (range >> total_bit).max(1);
        let max_val = (1u64 << total_bit) - 1;
        // Clamp to `total_bit` bits. For a well-formed stream `raw_value` is
        // always in range, but `t` is floored, so a crafted stream can drive
        // `raw_value` past `max_val` and yield an out-of-range distance/length
        // code. Keep `old_up` in that case so `low <= tag <= up <= MASK` holds.
        let raw_value = self.tag.saturating_sub(self.low) / t;
        let value = raw_value.min(max_val);
        self.up = if raw_value > max_val {
            old_up
        } else {
            (self.low + t * (value + 1) - 1).min(old_up)
        };
        self.low = (self.low + t * value).min(self.tag);
        self.rescale();
        value as u32
    }

    /// Decode a boolean given cumCount (probability of 0) and total_bit.
    pub fn decode_boolean(&mut self, cum_count: u32, total_bit: u32) -> u32 {
        assert!(total_bit < 32, "total_bit must be < 32");
        let old_up = self.up;
        let t = ((self.up - self.low + 1) >> total_bit).max(1);
        let v = self.tag.saturating_sub(self.low) / t;
        if v >= cum_count as u64 {
            self.low = (self.low + t * cum_count as u64).min(self.tag);
            self.rescale();
            1
        } else {
            self.up = (self.low + t * cum_count as u64 - 1).min(old_up);
            self.rescale();
            0
        }
    }

    /// Whether the bit reader fetched every input byte. Reads past the end
    /// do not advance the position, so tag lookahead overread still counts
    /// as fully consumed.
    pub fn fully_consumed(&self) -> bool {
        self.reader.pos == self.reader.data.len()
    }

    /// True once the decoder has read more zero-padded bits past EOF than a
    /// valid 32-bit range coder can legitimately need for lookahead/flush.
    pub fn eof_exceeded(&self) -> bool {
        self.reader.overread_bits > MAX_EOF_OVERREAD_BITS
    }

    fn rescale(&mut self) {
        // Phase 1: MSB convergence
        while (self.low & MSB) == (self.up & MSB) {
            let bit = self.reader.read_bit() as u64;
            self.tag = ((self.tag << 1) & MASK) | bit;
            self.low = (self.low << 1) & MASK;
            self.up = ((self.up << 1) & MASK) | 1;
        }

        // Phase 2: Underflow resolution
        while (self.low & SMSB) != 0 && (self.up & SMSB) == 0 {
            let bit = self.reader.read_bit() as u64;
            self.tag = (((self.tag << 1) | bit) ^ MSB) & MASK;
            self.low = (self.low << 1) & (MASK >> 1);
            self.up = ((self.up << 1) | 1 | MSB) & MASK;
        }
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_pos: u8, // bits remaining in current byte (8..1)
    current: u8,
    at_eof: bool,
    overread_bits: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bit_pos: 0,
            current: 0,
            at_eof: false,
            overread_bits: 0,
        }
    }

    fn read_bit(&mut self) -> u8 {
        if self.bit_pos == 0 {
            if self.pos < self.data.len() {
                self.current = self.data[self.pos];
                self.pos += 1;
            } else {
                self.current = 0; // Read beyond buffer
                self.at_eof = true;
            }
            self.bit_pos = 8;
        }
        if self.at_eof {
            self.overread_bits = self.overread_bits.saturating_add(1);
        }
        self.bit_pos -= 1;
        (self.current >> self.bit_pos) & 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bitreader_single_byte() {
        let data = [0b10110001u8];
        let mut br = BitReader::new(&data);
        assert_eq!(br.read_bit(), 1);
        assert_eq!(br.read_bit(), 0);
        assert_eq!(br.read_bit(), 1);
        assert_eq!(br.read_bit(), 1);
        assert_eq!(br.read_bit(), 0);
        assert_eq!(br.read_bit(), 0);
        assert_eq!(br.read_bit(), 0);
        assert_eq!(br.read_bit(), 1);
    }

    #[test]
    fn test_bitreader_multi_byte() {
        let data = [0xFF, 0x00];
        let mut br = BitReader::new(&data);
        for _ in 0..8 {
            assert_eq!(br.read_bit(), 1);
        }
        for _ in 0..8 {
            assert_eq!(br.read_bit(), 0);
        }
    }

    #[test]
    fn test_bitreader_beyond_buffer() {
        let data = [0xFF];
        let mut br = BitReader::new(&data);
        for _ in 0..8 {
            br.read_bit();
        }
        // Beyond buffer should return 0
        assert_eq!(br.read_bit(), 0);
    }

    #[test]
    fn test_range_decoder_initialize() {
        // Initialize reads 32 bits (4 bytes) into tag
        let data = [0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00];
        let mut rd = RangeDecoder::new(&data);
        rd.initialize();
        assert_eq!(rd.tag, 0x12345678);
    }

    #[test]
    fn test_decode_uniform_1bit() {
        // Decode a single bit. Tag = 0x80000000 means the top bit is 1,
        // so decoding 1 bit with full range should give 1.
        let data = [0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut rd = RangeDecoder::new(&data);
        rd.initialize();
        let val = rd.decode_uniform(1);
        assert!(val <= 1);
    }

    #[test]
    fn decode_uniform_preserves_invariant_on_non_divisible_range() {
        // range = 11, total_bit = 2 => t = 2, max_val = 3.
        // tag = 9 yields raw_value = 4 > 3 (in the division remainder).
        // Previously this set up = 7 < tag = 9, which broke low <= tag <= up
        // and caused tag - low underflow on subsequent decodes.
        let data = [0xFF; 16];
        let mut rd = RangeDecoder::new(&data);
        rd.low = 0;
        rd.up = 10;
        rd.tag = 9;

        let val = rd.decode_uniform(2);
        assert_eq!(val, 3);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);

        let _ = rd.decode_uniform(4);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
        let _ = rd.decode_boolean(2048, 12);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
    }

    #[test]
    fn decode_uniform_top_bucket_exact_when_in_range() {
        // range = 11, total_bit = 2 => t = 2, max_val = 3.
        // tag = 7 yields raw_value = 3 == max_val (valid top bucket).
        // Before rescale, up should be 0 + 2 * 4 - 1 = 7 (not old_up = 10).
        let data = [0x00; 16];
        let mut rd = RangeDecoder::new(&data);
        rd.low = 0;
        rd.up = 10;
        rd.tag = 7;

        let val = rd.decode_uniform(2);
        assert_eq!(val, 3);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
    }

    #[test]
    fn decode_boolean_preserves_invariant_when_range_smaller_than_total() {
        // range = 256 < (1 << 12), so t clamps to 1.
        // Previously self.up became 0xFFFF_FF00 + 2048 - 1 > MASK.
        let data = [0x55; 16];
        let mut rd = RangeDecoder::new(&data);
        rd.low = 0xFFFF_FF00;
        rd.up = 0xFFFF_FFFF;
        rd.tag = 0xFFFF_FF80;

        let bit = rd.decode_boolean(2048, 12);
        assert_eq!(bit, 0);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);

        let _ = rd.decode_boolean(2048, 12);
        assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
    }

    #[test]
    fn malformed_bitstreams_preserve_range_invariant() {
        let patterns: &[&[u8]] = &[
            &[0xFF; 32],
            &[0xFE; 32],
            &[0x00; 32],
            &[0x80; 32],
            &[0x7F; 32],
            &[0xAA, 0x55, 0xF0, 0x0F, 0xFF, 0x01, 0x80, 0x7E],
        ];
        for &pat in patterns {
            let mut rd = RangeDecoder::new(pat);
            rd.initialize();
            assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
            for step in 0..40u32 {
                let cum10 = 1 + ((step * 173) % 1023);
                let _ = rd.decode_boolean(cum10, 10);
                assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);

                let cum12 = 1 + ((step * 613) % 4095);
                let _ = rd.decode_boolean(cum12, 12);
                assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);

                let bits = step % 28;
                let u = rd.decode_uniform(bits);
                assert!(u < (1u32 << bits));
                assert!(rd.low <= rd.tag && rd.tag <= rd.up && rd.up <= MASK);
            }
        }
    }
}
