use neco_cbor::json_bridge::{cbor_from_json, JsonBridgeError};
use neco_cbor::CborValue;
use neco_json::{JsonNumber, JsonValue};

#[test]
fn integral_numbers_become_integers() {
    assert_eq!(
        cbor_from_json(&JsonValue::from(3_i64)),
        Ok(CborValue::Unsigned(3))
    );
    assert_eq!(
        cbor_from_json(&JsonValue::Number(JsonNumber::from_f64(-0.0).unwrap())),
        Ok(CborValue::Unsigned(0))
    );
    assert_eq!(
        cbor_from_json(&JsonValue::from(-42_i64)),
        Ok(CborValue::Negative(-42))
    );
    assert_eq!(
        cbor_from_json(&JsonValue::from(9_007_199_254_740_992_u64)),
        Ok(CborValue::Unsigned(9_007_199_254_740_992))
    );
    let maximum = JsonValue::Number(JsonNumber::new("18446744073709551615").unwrap());
    assert_eq!(cbor_from_json(&maximum), Ok(CborValue::Unsigned(u64::MAX)));
    assert_eq!(
        cbor_from_json(&JsonValue::from(i64::MIN)),
        Ok(CborValue::Negative(i64::MIN))
    );
}

#[test]
fn fractional_and_exponent_spellings_are_rejected() {
    for raw in ["1.5", "-0.25", "4503599627370495.5", "7.0", "1e2"] {
        let value = JsonValue::Number(JsonNumber::new(raw).unwrap());
        assert_eq!(
            cbor_from_json(&value),
            Err(JsonBridgeError::FloatNotSupported)
        );
    }
}

#[test]
fn integers_outside_the_supported_range_overflow() {
    let value = JsonValue::Number(JsonNumber::new("18446744073709551616").unwrap());
    assert_eq!(cbor_from_json(&value), Err(JsonBridgeError::NumberOverflow));
}
