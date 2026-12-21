//! Black-box acceptance tests for `libazo::extract_azo`.

use std::io::Cursor;
use std::path::Path;

use libazo::{AzoError, extract_azo};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    assert!(path.is_file(), "missing fixture: {}", path.display());
    std::fs::read(&path).expect("read fixture")
}

/// Independent IEEE 802.3 CRC-32 so black-box checks verify both the output
/// bytes and the CRC value returned by `extract_azo`.
fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn wrap_single_block(block_size: u32, compress_size: u32, payload: &[u8]) -> Vec<u8> {
    let mut s = vec![0x31, 0x00];
    s.extend_from_slice(&block_size.to_be_bytes());
    s.extend_from_slice(&compress_size.to_be_bytes());
    s.extend_from_slice(&(block_size ^ compress_size).to_be_bytes());
    s.extend_from_slice(payload);
    s.extend_from_slice(&[0u8; 12]);
    s
}

#[test]
fn real_azo_fixtures_extract_with_exact_crcs() {
    let fixtures: &[(&str, usize, u32, &[u8])] = &[
        ("aaa.txt.azo", 100, 0xAF70_7A64, b"aaaa"),
        (
            "gpl.txt.azo",
            36388,
            0xA293_0E54,
            b"                    GNU GENERAL PUBLIC LICENSE",
        ),
        ("bandizip32.exe.azo", 2_242_424, 0x6F34_2184, b"MZ"),
    ];

    for &(name, expected_len, expected_crc, prefix) in fixtures {
        let data = fixture_bytes(name);
        let mut out = Vec::new();
        let crc = extract_azo(
            &mut Cursor::new(&data),
            &mut out,
            data.len() as u64,
            Some(expected_len as u64),
            None,
        )
        .unwrap_or_else(|e| panic!("{name}: extract_azo failed: {e}"));

        assert_eq!(out.len(), expected_len, "{name}: wrong output length");
        assert!(out.starts_with(prefix), "{name}: unexpected prefix");
        assert_eq!(crc, expected_crc, "{name}: returned CRC mismatch");
        assert_eq!(
            ieee_crc32(&out),
            expected_crc,
            "{name}: computed CRC mismatch"
        );
    }
}

#[test]
fn max_output_and_decrypt_callback_behave_as_specified() {
    let data = fixture_bytes("gpl.txt.azo");
    let mut out = Vec::new();
    let err = extract_azo(
        &mut Cursor::new(&data),
        &mut out,
        data.len() as u64,
        Some(36387),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, AzoError::Failed(_)));

    // Verify decrypt callback operates before parsing stream header/blocks.
    let raw = fixture_bytes("aaa.txt.azo");
    let masked: Vec<u8> = raw.iter().map(|b| b ^ 0x5A).collect();
    let mut decrypted_out = Vec::new();
    let crc = extract_azo(
        &mut Cursor::new(&masked),
        &mut decrypted_out,
        masked.len() as u64,
        Some(100),
        Some(&mut |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                *b ^= 0x5A;
            }
        }),
    )
    .expect("decrypt + extract should succeed");
    assert_eq!(crc, 0xAF70_7A64);
    assert_eq!(decrypted_out, vec![b'a'; 100]);
}

#[test]
fn malformed_truncated_and_zero_compress_size_inputs_return_err() {
    let valid_terminal = [0x31u8, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    // Crafted malformed streams with exact declared compressed_size = stream.len().
    let malformed_cases: &[(&str, Vec<u8>)] = &[
        ("empty", vec![]),
        ("single_byte", vec![0x31]),
        ("unsupported_version_30", vec![0x30, 0x00, 0, 0, 0, 0]),
        ("unsupported_version_32", valid_terminal_with_ver(0x32)),
        ("truncated_block_header", vec![0x31, 0x00, 0, 0, 0, 1]),
        ("zero_block_size", wrap_single_block(0, 1, &[0x00])),
        ("zero_compress_size", wrap_single_block(16, 0, &[])),
        (
            "check_value_mismatch",
            vec![0x31, 0x00, 0, 0, 0, 10, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "truncated_block_payload",
            vec![0x31, 0x00, 0, 0, 0, 10, 0, 0, 0, 5, 0, 0, 0, 15, 1, 2],
        ),
        (
            "oversized_block_above_256mib",
            vec![
                0x31, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00,
                0x00,
            ],
        ),
        (
            "match_length_overshoot",
            wrap_single_block(2, 5, &[0xFF; 5]),
        ),
    ];

    for (label, stream) in malformed_cases {
        let mut out = Vec::new();
        let res = extract_azo(
            &mut Cursor::new(stream),
            &mut out,
            stream.len() as u64,
            None,
            None,
        );
        assert!(
            matches!(res, Err(AzoError::Failed(_))),
            "{label}: expected Err(AzoError::Failed(_)), got {res:?}"
        );
    }

    // Stream shorter than declared `compressed_size`.
    let mut out = Vec::new();
    let res = extract_azo(
        &mut Cursor::new(&valid_terminal),
        &mut out,
        valid_terminal.len() as u64 + 1,
        None,
        None,
    );
    assert!(matches!(res, Err(AzoError::Failed(_))));

    // Every truncation point of a valid stream must fail without panicking.
    let aaa = fixture_bytes("aaa.txt.azo");
    for cut in 0..aaa.len() {
        let slice = &aaa[..cut];
        let mut buf = Vec::new();
        let res = extract_azo(&mut Cursor::new(slice), &mut buf, cut as u64, None, None);
        assert!(
            res.is_err(),
            "truncation at {cut}/{} unexpectedly succeeded",
            aaa.len()
        );
    }
}

fn valid_terminal_with_ver(ver: u8) -> Vec<u8> {
    let mut v = vec![ver, 0x00];
    v.extend_from_slice(&[0u8; 12]);
    v
}

#[test]
fn range_decoder_edge_case_payloads_never_panic_in_debug() {
    let edge_payloads: &[&[u8]] = &[
        &[0xFF],
        &[0xFF; 4],
        &[0xFF; 16],
        &[0xFF; 64],
        &[0x00],
        &[0x00; 4],
        &[0x00; 32],
        &[0xFE; 24],
        &[0x80; 24],
        &[0x7F; 24],
        &[0xAA, 0x55, 0xFF, 0x00, 0x80, 0x7F, 0x01, 0xFE, 0xFF, 0xFF],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x01, 0xAA, 0x55],
    ];

    for &payload in edge_payloads {
        for &flags in &[0x00u8, 0x01u8] {
            for &block_size in &[1u32, 2, 3, 7, 16, 64, 512, 4096] {
                let cs = payload.len() as u32;
                if cs == block_size {
                    // Stored block; test compressed path specifically as well.
                    continue;
                }
                let mut stream = vec![0x31, flags];
                stream.extend_from_slice(&block_size.to_be_bytes());
                stream.extend_from_slice(&cs.to_be_bytes());
                stream.extend_from_slice(&(block_size ^ cs).to_be_bytes());
                stream.extend_from_slice(payload);
                stream.extend_from_slice(&[0u8; 12]);

                let mut out = Vec::new();
                let _ = extract_azo(
                    &mut Cursor::new(&stream),
                    &mut out,
                    stream.len() as u64,
                    None,
                    None,
                );
            }
        }
    }

    // Mutate every byte inside `aaa.txt.azo` compressed payload and verify no panics.
    let aaa = fixture_bytes("aaa.txt.azo");
    for idx in 14..aaa.len().saturating_sub(12) {
        for mask in [0xFFu8, 0x01, 0x80] {
            let mut mutated = aaa.clone();
            mutated[idx] ^= mask;
            let mut out = Vec::new();
            let _ = extract_azo(
                &mut Cursor::new(&mutated),
                &mut out,
                mutated.len() as u64,
                Some(1024),
                None,
            );
        }
    }
}
