# neco-car

[日本語](README-ja.md)

neco-car parses and writes files in the CAR v1 format.

CAR (Content Addressable aRchive) is a format that bundles blocks of data into a single file, pairing each block with an identifier derived from its hash.

IPFS (a protocol for distributed file sharing) and IPLD (a data model that links data through references by hash) call this identifier a CID and use CAR to exchange data.

The crate encodes and decodes the header and CIDs through the following crates.

- [neco-cbor](../neco-cbor): decodes and encodes the header. The header uses DAG-CBOR (the CBOR binary format with added constraints, such as representing a CID with tag 42)
- [neco-cid](../neco-cid): parses CIDs and converts them to bytes when writing

## Features

- Parsing CAR v1 files: reads a DAG-CBOR header prefixed with its length as a varint (variable-length integer), followed by a sequence of sections, each likewise length-prefixed. Each section holds one block made of a CID and data
- Writing CAR v1 files: builds the file bytes from a list of root CIDs and a list of CID and data pairs
- Error type: every parse and write failure comes back as a `CarError` variant specific to its cause
- Implemented entirely in safe Rust

## Usage

### Parse a CAR v1 file

```rust
use neco_car::{parse_v1, CarError};

fn root_count(bytes: &[u8]) -> Result<usize, CarError> {
    let car = parse_v1(bytes)?;
    Ok(car.roots().len())
}
```

### Take ownership of the roots and blocks

```rust
use neco_car::CarV1;
use neco_cid::Cid;

fn decompose(car: CarV1) -> (Vec<Cid>, Vec<(Cid, Vec<u8>)>) {
    let (roots, blocks) = car.into_parts();
    let blocks = blocks.into_iter().map(|entry| entry.into_parts()).collect();
    (roots, blocks)
}
```

### Write a CAR v1 file

```rust
use neco_car::write_v1;
use neco_cid::{Cid, Codec};

fn write_single_block(data: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    let root = Cid::compute(Codec::Raw, data)?;
    Ok(write_v1(&[root.clone()], &[(root, data)])?)
}
```

## API

### Crate-level functions

```rust
fn parse_v1(input: &[u8]) -> Result<CarV1, CarError>
fn write_v1(roots: &[Cid], blocks: &[(Cid, &[u8])]) -> Result<Vec<u8>, CarError>
```

- `parse_v1`: parses bytes as a CAR v1 file
- `write_v1`: encodes roots and blocks into the bytes of a CAR v1 file

### `CarV1`

A struct representing a parsed CAR v1 file.

| Method | Description |
|--------|-------------|
| `roots() -> &[Cid]` | Slice of the root CIDs declared in the header |
| `blocks() -> &[CarEntry]` | Slice of all blocks in the file |
| `into_parts() -> (Vec<Cid>, Vec<CarEntry>)` | Takes ownership and returns the roots and blocks |

### `CarEntry`

A struct representing one block in a CAR v1 file.

| Method | Description |
|--------|-------------|
| `cid() -> &Cid` | The CID identifying this block |
| `data() -> &[u8]` | The bytes of the block data |
| `into_parts() -> (Cid, Vec<u8>)` | Takes ownership and returns the CID and data |

### `CarError`

| Variant | Description |
|---------|-------------|
| `UnexpectedEnd` | The input ended partway through |
| `VarintOverflow` | A varint continued past its 10th byte |
| `InvalidHeader(DecodeErrorKind)` | Decoding the DAG-CBOR header failed |
| `HeaderNotMap` | The header is a value other than a CBOR map |
| `MissingHeaderField(&'static str)` | A required header field (version or roots) is missing, or the version value is something other than an unsigned integer |
| `UnsupportedVersion(u64)` | The CAR version is a value other than 1 |
| `RootsNotArray` | The value of the `roots` field is something other than a CBOR array |
| `InvalidRootCid(CidError)` | Parsing a root CID failed |
| `InvalidBlockCid(CidError)` | Parsing a block CID failed |
| `BlockLengthMismatch` | Returned when the CID length in a block exceeds the block section length. This error is unused by the current input handling |
| `EmptySection` | A block section has a length of 0 |
| `InvalidCidLink` | A root element is an untagged value. A tag other than 42, a tag 42 payload whose first byte differs from 0x00, and a tag 42 payload that is something other than a byte string are reported as `InvalidHeader(UnsupportedTag(_))` |
| `HeaderEncode(EncodeError)` | Encoding the DAG-CBOR header failed during writing |

## License

MIT
