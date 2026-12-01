# neco-sha2

[日本語](README-ja.md)

neco-sha2 implements the SHA-256 hash function, along with message authentication, key derivation, and deterministic nonce derivation built on it.

- SHA-256: hash function (RFC 6234 and FIPS 180-4)
- HMAC-SHA256: keyed message authentication code using SHA-256 (RFC 2104)
- HKDF-SHA256: key derivation function using HMAC-SHA256 (RFC 5869)
- RFC 6979 deterministic nonce: derives a signature nonce from a secret key and a message hash

## Usage

```rust
use neco_sha2::{Hkdf, Hmac, Sha256};

fn examples() -> Result<(), Box<dyn std::error::Error>> {
    // Compute SHA-256 in one call
    let hash = Sha256::digest(b"hello")?;

    // Feed split input to SHA-256 in order
    let mut h = Sha256::new();
    h.update(b"hel")?;
    h.update(b"lo")?;
    assert_eq!(h.finalize(), hash);

    // HMAC-SHA256
    let mut h = Hmac::new(b"key")?;
    h.update(b"message")?;
    let mac = h.finalize();

    // HKDF-SHA256
    let prk = Hkdf::extract(b"salt", b"input keying material")?;
    let okm = prk.expand(b"info", 32)?;
    Ok(())
}
```

Signatures of the streaming methods:

```text
Sha256::update(&mut self, data: &[u8]) -> Result<(), Sha256Error>
Hmac::update(&mut self, data: &[u8]) -> Result<&mut Self, Sha256Error>
Hmac::finalize(self) -> [u8; 32]
```

- `Sha256::update`: returns `()` on success
- `Hmac::update`: returns a mutable reference to itself on success, allowing calls to be chained with `?`
- `Hmac::finalize`: consumes the state and returns the 32-byte MAC

## Input length limit

Because RFC 6234 limits SHA-256 messages to fewer than 2^64 bits, the accepted input is capped at 2^61 - 1 bytes, the value of the constant `MAX_MESSAGE_BYTES`.

When the input exceeds the limit, `Sha256Error::MessageTooLong` is returned.

- `Sha256::update`: fails when the accumulated input would exceed the limit, leaving the state unchanged
- `Sha256::digest`: fails when the input slice exceeds the limit

The inner HMAC hash is computed over a 64-byte key block followed by the input. Keys longer than 64 bytes are first hashed with SHA-256, so the key limit and the input limit are different values:

- Key: the same as `MAX_MESSAGE_BYTES`
- Input: `MAX_MESSAGE_BYTES` minus 64, in total

The HMAC functions also return `Sha256Error::MessageTooLong` when the key or
the input exceeds its limit.

- `Hmac::new`: the key exceeds its limit
- `Hmac::update`: the accumulated input exceeds its limit
- `Hmac::mac`: the key or the input exceeds its limit

## HKDF output length and failures

The derived key material can either be written into a caller-provided buffer
or be returned in an allocated buffer.

- `Prk::expand_into`: writes using only the caller's buffer
- `Prk::expand`: returns the result in an allocated buffer; requires the `alloc` feature

```rust
use neco_sha2::{Hkdf, HkdfError};

fn derive() -> Result<(), HkdfError> {
    let prk = Hkdf::extract(b"salt", b"input keying material")?;

    let mut okm = [0u8; 32];
    prk.expand_into(b"info", &mut okm)?;

    let okm = prk.expand(b"info", 32)?;
    Ok(())
}
```

The HKDF functions report failures as `HkdfError`. RFC 5869 limits the output length to 8160 bytes (255 times the 32-byte hash length).

- `HkdfError::OutputTooLong { requested, maximum }`: the requested length exceeds 8160 bytes
- `HkdfError::AllocationFailed { required }`: allocating `required` bytes for the output buffer failed
- `HkdfError::Hash(Sha256Error)`: the salt, input keying material, or info exceeds the HMAC input limit

## RFC 6979 deterministic nonce

`rfc6979::generate_k` derives a deterministic signature nonce for elliptic curves with a 256-bit order. Pass the secret key, message hash, and curve order as big-endian 32-byte arrays.

- Order (`order`): a 256-bit value whose most significant bit is 1
- Secret key (`secret`): a value satisfying `0 < secret < order`
- Hash (`digest`): reduced modulo the order internally (bits2octets); pass the unreduced digest

The return type is `Result<[u8; 32], Rfc6979Error>`.

- `Rfc6979Error::InvalidOrder`: the order is shorter than 256 bits
- `Rfc6979Error::InvalidSecretKey`: the secret key is 0, or greater than or equal to the order

The same secret key, hash, and order always yield the same nonce.

The following example sets the secret key to 1 and derives a nonce from the
SHA-256 hash of `b"sample"`.

```rust
use neco_sha2::{rfc6979::generate_k, Sha256};

fn nonce_for_sample(order: &[u8; 32]) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let hash = Sha256::digest(b"sample")?;
    Ok(generate_k(&secret, &hash, order)?)
}
```

## Features

| Feature | Enables |
|---------|---------|
| `std` (default) | linkage against the standard library, and `alloc` |
| `alloc` | `Prk::expand` |

The following types and functions run on `core` alone and are available with
any combination of features.

- `Sha256`
- `Hmac`
- `Hkdf::extract`
- `Prk::expand_into`
- `Prk::from_bytes`
- `Prk::as_bytes`
- `rfc6979::generate_k`

Removing the standard library linkage builds the crate in a `no_std`
configuration for embedded and bare-metal targets.

## License

MIT
