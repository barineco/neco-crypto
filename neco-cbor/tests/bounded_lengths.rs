use neco_cbor::{decode, decode_dag, decode_one, CborValue, DecodeError, DecodeErrorKind};

fn assert_error(input: &[u8], kind: DecodeErrorKind, position: usize) {
    let expected = DecodeError::new(kind, position);
    assert_eq!(decode(input), Err(expected.clone()), "decode: {input:02x?}");
    assert_eq!(
        decode_dag(input),
        Err(expected.clone()),
        "decode_dag: {input:02x?}"
    );
    assert_eq!(decode_one(input), Err(expected), "decode_one: {input:02x?}");
}

fn assert_value(input: &[u8], expected: CborValue) {
    assert_eq!(decode(input), Ok(expected.clone()));
    assert_eq!(decode_dag(input), Ok(expected.clone()));
    assert_eq!(decode_one(input), Ok((expected.clone(), input.len())));

    let mut with_trailing = input.to_vec();
    with_trailing.push(0xf6);
    let trailing = DecodeError::new(DecodeErrorKind::TrailingContent, input.len());
    assert_eq!(decode(&with_trailing), Err(trailing.clone()));
    assert_eq!(decode_dag(&with_trailing), Err(trailing));
    assert_eq!(decode_one(&with_trailing), Ok((expected, input.len())));
}

fn length_header(major: u8, additional: u8, length: u64) -> Vec<u8> {
    let mut input = vec![(major << 5) | additional];
    let encoded = length.to_be_bytes();
    match additional {
        0..=23 => assert_eq!(length, u64::from(additional)),
        24 => input.extend_from_slice(&encoded[7..]),
        25 => input.extend_from_slice(&encoded[6..]),
        26 => input.extend_from_slice(&encoded[4..]),
        27 => input.extend_from_slice(&encoded),
        _ => panic!("unsupported length header"),
    }
    input
}

#[test]
fn consumer_huge_nested_array_returns_unexpected_end() {
    let input = [
        0xa2, 0x61, 0x65, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x61, 0x6c, 0xf6,
    ];
    assert_error(&input, DecodeErrorKind::UnexpectedEnd, 12);
}

#[test]
fn huge_lengths_and_host_index_boundaries_return_unexpected_end() {
    let mut lengths = vec![u64::MAX, usize::MAX as u64, isize::MAX as u64, 1_u64 << 32];
    if let Some(above_host_index) = (usize::MAX as u64).checked_add(1) {
        lengths.push(above_host_index);
    }
    for major in 2..=5 {
        for &length in &lengths {
            let mut input = length_header(major, 27, length);
            input.extend_from_slice(&[0x60, 0xf6]);
            assert_error(&input, DecodeErrorKind::UnexpectedEnd, 9);
        }
    }
}

#[test]
fn each_length_encoding_checks_remaining_input_before_decoding_items() {
    for major in 2..=5 {
        for additional in [2, 24, 25, 26, 27] {
            let mut input = length_header(major, additional, 2);
            let header_end = input.len();
            input.push(0x60);
            if major == 5 {
                input.extend_from_slice(&[0xf6, 0x60]);
            }
            assert_error(&input, DecodeErrorKind::UnexpectedEnd, header_end);
        }
        let input = length_header(major, 1, 1);
        assert_error(&input, DecodeErrorKind::UnexpectedEnd, 1);
    }
}

#[test]
fn truncated_length_arguments_return_unexpected_end() {
    for major in 2..=5 {
        for additional in 24..=27 {
            let header = length_header(major, additional, 1);
            for end in 1..header.len() {
                assert_error(&header[..end], DecodeErrorKind::UnexpectedEnd, 1);
            }
        }
    }
}

#[test]
fn empty_and_exact_remaining_lengths_preserve_values() {
    for additional in [0, 24, 25, 26, 27] {
        for (major, expected) in [
            (2, CborValue::Bytes(vec![])),
            (3, CborValue::Text(String::new())),
            (4, CborValue::Array(vec![])),
            (5, CborValue::Map(vec![])),
        ] {
            assert_value(&length_header(major, additional, 0), expected);
        }
    }
    for additional in [1, 24, 25, 26, 27] {
        for (major, payload, expected) in [
            (2, vec![0x61], CborValue::Bytes(vec![0x61])),
            (3, vec![0x61], CborValue::Text("a".into())),
            (4, vec![0xf6], CborValue::Array(vec![CborValue::Null])),
            (
                5,
                vec![0x60, 0xf6],
                CborValue::Map(vec![(CborValue::Text(String::new()), CborValue::Null)]),
            ),
        ] {
            let mut input = length_header(major, additional, 1);
            input.extend_from_slice(&payload);
            assert_value(&input, expected);
        }
    }
}

#[test]
fn map_count_uses_half_of_remaining_bytes_with_odd_remainders() {
    assert_value(
        &[0xa1, 0x61, b'a', 0xf6],
        CborValue::Map(vec![(CborValue::Text("a".into()), CborValue::Null)]),
    );
    assert_error(&[0xa2, 0x60, 0xf6, 0x60], DecodeErrorKind::UnexpectedEnd, 1);
}

#[test]
fn nested_truncation_is_checked_at_the_inner_declaration() {
    assert_error(&[0x81, 0x42, 0x00], DecodeErrorKind::UnexpectedEnd, 2);
    assert_error(&[0xa1, 0x60, 0x82, 0xf6], DecodeErrorKind::UnexpectedEnd, 3);
    assert_error(&[0x82, 0xf6, 0x61], DecodeErrorKind::UnexpectedEnd, 3);
}

#[test]
fn sufficient_minimum_bytes_still_require_complete_values() {
    assert_error(&[0x81, 0x18], DecodeErrorKind::UnexpectedEnd, 2);
    assert_error(&[0xa1, 0x60, 0x18], DecodeErrorKind::UnexpectedEnd, 3);
    assert_error(&[0x61, 0xff], DecodeErrorKind::InvalidUtf8, 1);
}

#[test]
fn nesting_depth_boundary_is_preserved() {
    let mut input = vec![0x81; 128];
    input.push(0xf6);
    let mut expected = CborValue::Null;
    for _ in 0..128 {
        expected = CborValue::Array(vec![expected]);
    }
    assert_value(&input, expected);
    input.insert(0, 0x81);
    assert_error(&input, DecodeErrorKind::NestingTooDeep, 129);
}

#[test]
fn chained_tag_42_obeys_nesting_depth_limit() {
    let nested_tags = [0xd8u8, 0x2a].repeat(129);
    assert_error(&nested_tags, DecodeErrorKind::NestingTooDeep, 258);

    let deep_tags = [0xd8u8, 0x2a].repeat(4096);
    assert_error(&deep_tags, DecodeErrorKind::NestingTooDeep, 258);
}
