# neco-sha1

[日本語](README-ja.md)

neco-sha1 implements the SHA-1 hash function in compliance with RFC 3174.

Use this crate for interoperability with existing protocols that require SHA-1. Because SHA-1 has known weaknesses in collision resistance, use a modern hash function such as SHA-256 from [neco-sha2](https://docs.rs/neco-sha2) for new applications that need collision resistance.

## Usage

```rust
use neco_sha1::{Sha1, Sha1Error};

fn hash_examples() -> Result<(), Sha1Error> {
    // Compute in one call
    let hash = Sha1::digest(b"hello")?;

    // Feed split input in order
    let mut h = Sha1::new();
    h.update(b"hel")?;
    h.update(b"lo")?;
    assert_eq!(h.finalize(), hash);
    Ok(())
}
```

`update` can be called any number of times with chunks of any length.
`finalize` consumes the state and returns the 20-byte hash.

Because RFC 3174 limits messages to fewer than 2^64 bits, the accepted input is capped at 2^61 - 1 bytes, the value of the constant `MAX_MESSAGE_BYTES`.

When the input exceeds the limit, `Sha1Error::MessageTooLong` is returned.

- `update`: fails when the accumulated input would exceed the limit, leaving the state unchanged
- `digest`: fails when the input slice exceeds the limit

## Features

| Feature | Enables |
|---------|---------|
| `std` (default) | linkage against the standard library |

Hashing uses only `core` and fixed-size buffers, so disabling the default feature builds the crate in a `no_std` configuration for embedded and bare-metal targets.

## License

MIT
