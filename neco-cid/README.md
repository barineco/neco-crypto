# neco-cid

[日本語](README-ja.md)

neco-cid computes CIDv1, version 1 of the CID (an identifier derived from the hash of the data), and encodes and decodes it.

It serves CID computation and conversion in IPLD (a data model that links data through references by hash) and AT Protocol (a protocol for decentralized social networks).

It uses [neco-sha2](../neco-sha2) for SHA-256 computation.

## Features

- CIDv1 computation and conversion to and from bytes
- Conversion to and from multibase (a string format whose first character names the encoding): lowercase base32 with the prefix `b`
- Supported codecs (numbers that identify the data format): `dag-cbor` (0x71), `raw` (0x55)
- Hash function: fixed to SHA-256

## Usage

### Compute a CID

```rust
use neco_cid::{Cid, Codec, Base, CidError};

fn compute_example(data: &[u8]) -> Result<String, CidError> {
    let cid = Cid::compute(Codec::DagCbor, data)?;
    Ok(cid.to_multibase(Base::Base32Lower))
    // a lowercase base32 string such as "bafyrei..."
}
```

### Decode from a multibase string

```rust
use neco_cid::{Cid, Codec, Base, CidError};

fn decode_roundtrip(data: &[u8]) -> Result<Cid, CidError> {
    let cid = Cid::compute(Codec::Raw, data)?;
    let encoded = cid.to_multibase(Base::Base32Lower);
    Cid::from_multibase(&encoded)
}
```

### Convert to and from bytes

```rust
use neco_cid::{Cid, CidError};

fn bytes_roundtrip(cid: &Cid) -> Result<bool, CidError> {
    let bytes = cid.to_bytes();
    let (decoded, consumed) = Cid::from_bytes(&bytes)?;
    Ok(decoded == *cid && consumed == bytes.len())
}
```

## API

### `Cid`

A struct representing a CIDv1. It implements the following traits for debug output, cloning, equality comparison, and use as a hash table key.

- `Debug`
- `Clone`
- `PartialEq`
- `Eq`
- `Hash`

```rust
fn compute(codec: Codec, data: &[u8]) -> Result<Cid, CidError>
fn from_bytes(input: &[u8]) -> Result<(Cid, usize), CidError>
fn to_bytes(&self) -> Vec<u8>
fn to_multibase(&self, base: Base) -> String
fn from_multibase(input: &str) -> Result<Cid, CidError>
fn codec(&self) -> Codec
fn digest(&self) -> &[u8; 32]
```

- `compute`: builds a CID from the SHA-256 hash of the data
- `from_bytes`: decodes a CID from bytes and returns the CID together with the number of bytes read
- `to_bytes`: encodes the CID as bytes
- `to_multibase`: encodes the CID as a multibase string in the format of the given `Base`
- `from_multibase`: decodes a CID from a multibase string
- `codec`: returns the codec
- `digest`: returns the SHA-256 hash

### Crate-level functions

```rust
fn base32lower_encode(input: &[u8]) -> String
```

`base32lower_encode` encodes bytes as RFC 4648 lowercase base32, unpadded. In a multibase string, the output of this encoding follows the prefix `b`.

### `Codec`

| Variant | Value | Description |
|---------|-------|-------------|
| `Codec::DagCbor` | `0x71` | DAG-CBOR |
| `Codec::Raw` | `0x55` | Arbitrary bytes (raw) |

### `Base`

| Variant | Prefix | Description |
|---------|--------|-------------|
| `Base::Base32Lower` | `b` | RFC 4648 lowercase base32, unpadded |

### `CidError`

| Variant | Description |
|---------|-------------|
| `InvalidVersion(u64)` | The CID version is a value other than 1 |
| `UnsupportedCodec(u64)` | The codec number is a value other than 0x71 or 0x55 |
| `UnsupportedHashCode(u64)` | The hash function number is a value other than SHA-256 (0x12) |
| `InvalidDigestLength` | The hash length declared by the CID differs from 32 bytes |
| `InvalidMultibase` | The multibase string is malformed |
| `UnexpectedEnd` | The input ended partway through |
| `VarintOverflow` | A varint (variable-length integer) value exceeds the 64-bit range |
| `Hash(Sha256Error)` | The SHA-256 input exceeds the length limit |

## License

MIT
