# neco-cbor

[日本語](README-ja.md)

`neco-cbor` is a strict CBOR (RFC 8949) and DAG-CBOR (IPLD deterministic encoding / DRISL) codec for IPLD and AT Protocol data.

It uses [neco-cid](../neco-cid), [neco-base64](../neco-base64), and `neco-json` from [neco-parser](https://github.com/barineco/neco-parser).

## Features

- Minimal dependencies: declares `#![no_std]` and uses `alloc` for variable-length values
- Strict CBOR decoding and encoding: implements RFC 8949 and rejects floating-point numbers and indefinite-length items
- Deterministic DAG-CBOR validation: `decode_dag` enforces minimal integer encodings, text-only map keys, length-first lexicographical key order, duplicate rejection, and tag-42 (CID link) restriction
- Single-item streaming decode: `decode_one` decodes one leading CBOR item and returns the byte count consumed
- Exact JSON bridge: converts between CBOR and JSON values with `$bytes`, `$link`, and exact 64-bit integer ranges

## Usage

### Decode CBOR

```rust
use neco_cbor::{decode, CborValue, DecodeError};

fn decode_example(bytes: &[u8]) -> Result<CborValue, DecodeError> {
    decode(bytes)
}
```

```rust
use neco_cbor::{CborValue, AccessError};

fn x_field(value: &CborValue) -> Result<u64, AccessError> {
    value.required_unsigned("x")
}
```

### Decode DAG-CBOR

```rust
use neco_cbor::{decode_dag, CborValue, DecodeError};

fn decode_dag_example(bytes: &[u8]) -> Result<CborValue, DecodeError> {
    decode_dag(bytes)
}
```

### Encode CBOR

```rust
extern crate alloc;
use neco_cbor::{encode, CborValue, EncodeError};
use alloc::vec;
use alloc::vec::Vec;

fn encode_example() -> Result<Vec<u8>, EncodeError> {
    let value = CborValue::Map(vec![
        (CborValue::Text("n".into()), CborValue::Unsigned(42)),
    ]);
    encode(&value)
}
```

### Encode DAG-CBOR

```rust
extern crate alloc;
use neco_cbor::{encode_dag, CborValue, EncodeError};
use alloc::vec::Vec;

fn encode_dag_example(value: &CborValue) -> Result<Vec<u8>, EncodeError> {
    encode_dag(value)
}
```

### Read Tag 42 (CID link)

```rust
use neco_cbor::CborValue;

fn cid_identity_bytes(value: &CborValue) -> Option<&[u8]> {
    if let Some((42, inner)) = value.as_tag() {
        inner.as_bytes()
    } else {
        None
    }
}
```

### Convert between JSON and CBOR

```rust
use neco_cbor::json_bridge::{cbor_from_json, cbor_to_json, JsonBridgeError};
use neco_json::JsonValue;

fn roundtrip(json: &JsonValue) -> Result<JsonValue, JsonBridgeError> {
    let cbor = cbor_from_json(json)?;
    cbor_to_json(&cbor)
}
```

`cbor_from_json` and `cbor_to_json` represent CBOR byte strings and tag 42 CID links as JSON objects, respectively.

- byte string: an object with a `$bytes` key holding a Base64 string
- CID link (tag 42): an object with a `$link` key holding a multibase CID string

```rust
extern crate alloc;
use neco_cbor::json_bridge::{cbor_from_json, JsonBridgeError};
use neco_cbor::CborValue;
use neco_json::JsonValue;
use alloc::vec;

fn bytes_field(base64: &str) -> Result<CborValue, JsonBridgeError> {
    let json = JsonValue::Object(vec![
        ("$bytes".into(), JsonValue::String(base64.into())),
    ]);
    cbor_from_json(&json)
}
```

## API

### Top-level functions

| Item | Description |
| --- | --- |
| `decode(input: &[u8]) -> Result<CborValue, DecodeError>` | Decode a complete byte slice as CBOR (rejects trailing bytes) |
| `decode_one(input: &[u8]) -> Result<(CborValue, usize), DecodeError>` | Decode one leading CBOR value and return it with the bytes consumed |
| `decode_dag(input: &[u8]) -> Result<CborValue, DecodeError>` | Decode a byte slice as DAG-CBOR and validate deterministic constraints |
| `encode(value: &CborValue) -> Result<Vec<u8>, EncodeError>` | Encode a `CborValue` to CBOR bytes |
| `encode_dag(value: &CborValue) -> Result<Vec<u8>, EncodeError>` | Sort map keys into deterministic DAG-CBOR order and encode to bytes |

### `cid_tag` module

- `encode_cid_tag`: encode a CID as a tag 42 value
- `decode_cid_tag`: decode a CID from a tag 42 value
- `decode_optional_cid_tag`: return None for Null, and otherwise behave like `decode_cid_tag`
- `CidTagError`: failure reasons when decoding a tag 42 value

### `CborValue`

Represents the CBOR value shapes this crate supports.

```
Unsigned(u64)
Negative(i64)
Bytes(Vec<u8>)
Text(String)
Array(Vec<CborValue>)
Map(Vec<(CborValue, CborValue)>)
Tag(u64, Box<CborValue>)
Bool(bool)
Null
```

- `Unsigned` and `Negative` hold exact integers

#### Value extraction (`Option`)

| Item | Description |
|------|-------------|
| `as_unsigned() -> Option<u64>` | Extract unsigned integer |
| `as_negative() -> Option<i64>` | Extract negative integer |
| `as_bytes() -> Option<&[u8]>` | Extract byte slice |
| `as_text() -> Option<&str>` | Extract text slice |
| `as_array() -> Option<&[CborValue]>` | Extract array slice |
| `as_map() -> Option<&[(CborValue, CborValue)]>` | Extract map entry slice |
| `as_tag() -> Option<(u64, &CborValue)>` | Extract tag number and inner value |
| `as_bool() -> Option<bool>` | Extract bool |
| `is_null() -> bool` | Returns true for Null |
| `get(key: &str) -> Option<&CborValue>` | Look up a map field by text key |

#### Required field accessors

Return `Err(AccessError)` for a non-map value, a missing field, or a type mismatch.

| Item | Description |
|------|-------------|
| `required_text(key) -> Result<&str, AccessError>` | Required text field |
| `required_bytes(key) -> Result<&[u8], AccessError>` | Required bytes field |
| `required_unsigned(key) -> Result<u64, AccessError>` | Required unsigned integer field |
| `required_negative(key) -> Result<i64, AccessError>` | Required negative integer field |
| `required_bool(key) -> Result<bool, AccessError>` | Required bool field |
| `required_array(key) -> Result<&[CborValue], AccessError>` | Required array field |
| `required_map(key) -> Result<&[(CborValue, CborValue)], AccessError>` | Required map field |
| `required_tag(key) -> Result<(u64, &CborValue), AccessError>` | Required tag field |

### JSON bridge (`json_bridge` module)

| Item | Description |
|------|-------------|
| `cbor_from_json(json: &JsonValue) -> Result<CborValue, JsonBridgeError>` | Convert a JSON value to a `CborValue` |
| `cbor_to_json(cbor: &CborValue) -> Result<JsonValue, JsonBridgeError>` | Convert a `CborValue` to a JSON value |

`cbor_from_json` reads the input spelling stored by `JsonNumber` and checks the integer range.

- Decimal integer: Convert to a CBOR integer.
- Supported endpoints: `i64::MIN` and `u64::MAX`.
- Fraction or exponent spelling: Return `FloatNotSupported`.
- Unsupported integer magnitude: Return `NumberOverflow`.

#### `JsonBridgeError` variants

| Variant | Description |
| --- | --- |
| `NumberOverflow` | JSON integer spelling exceeds the supported signed-minimum or unsigned-maximum range |
| `NonTextMapKey` | CBOR map key is non-text during JSON conversion |
| `UnsupportedTag(u64)` | CBOR tag number is other than 42 during JSON conversion |
| `Base64(neco_base64::Base64Error)` | Base64 encoding or decoding failed; the `source` method returns the inner error |
| `InvalidBase64(String)` | `$bytes` object value is a non-string value |
| `InvalidCidLink(String)` | `$link` string or tag-42 payload fails CID parsing |
| `FloatNotSupported` | JSON number spelling includes a fractional part or exponent |

`cbor_to_json` preserves the full unsigned and negative 64-bit integer ranges losslessly in JSON output.

### Error types

| Item | Description |
|------|-------------|
| `DecodeError` | Decode failure with byte position and kind |
| `DecodeErrorKind` | Specific decode failure reason (see below) |
| `EncodeError` | Encode failure (see below) |
| `AccessError` | Field access failure (see below) |

#### `DecodeError` methods

- `new`: build an error from a kind and a position
- `kind`: return the failure kind
- `position`: return the byte position of the failure

#### `DecodeErrorKind` variants

| Variant | Description |
|---------|-------------|
| `UnexpectedEnd` | Input ended prematurely |
| `InvalidMajorType(u8)` | Unknown major type |
| `NestingTooDeep` | Nesting depth exceeded |
| `IndefiniteLength` | Indefinite-length items are not supported |
| `FloatNotAllowed` | Floating-point values are not supported |
| `UnsortedMapKeys` | Map keys are not sorted in DAG-CBOR order |
| `NonCanonicalInteger` | Integer is not minimally encoded |
| `DuplicateMapKey` | Duplicate map key |
| `TrailingContent` | Trailing bytes after the CBOR value |
| `InvalidUtf8` | Text string is not valid UTF-8 |
| `NonTextMapKey` | Map key is not text in DAG-CBOR mode |
| `UnsupportedTag(u64)` | Unsupported tag number |
| `IntegerOverflow` | Integer exceeds the target representation |

#### `EncodeError` variants

| Variant | Description |
|---------|-------------|
| `NonTextKeyInDagMode` | Map key is not text in DAG-CBOR mode |
| `DuplicateKeyInDagMode` | Duplicate map key in DAG-CBOR mode |
| `UnsupportedTag(u64)` | Unsupported tag number |
| `InvalidTag42Payload` | Tag 42 payload must be a byte string prefixed with `0x00` |
| `InvalidNegativeValue(i64)` | `Negative` value is not less than zero |

#### `AccessError` variants

| Variant | Description |
|---------|-------------|
| `NotAMap` | The value is not a map |
| `MissingField(String)` | The named field is absent |
| `TypeMismatch { field, expected }` | The named field's type differs from the expected one |

## License

MIT
