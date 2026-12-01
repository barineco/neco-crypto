# neco-crypto

[日本語](README-ja.md)

`neco-crypto` is a collection of safe Rust crates for cryptographic hashing, key derivation, elliptic-curve signing, content addressing with deterministic serialization, and memory-only key storage.

## Crates

Each crate is independently publishable and can be combined as needed.

### Hashing, key derivation, and encoding

| Crate | Role | `no_std` support |
| --- | --- | --- |
| [`neco-sha1`](neco-sha1) | SHA-1 hash function for legacy format compatibility | Yes |
| [`neco-sha2`](neco-sha2) | SHA-256, HMAC-SHA256, HKDF-SHA256, and RFC 6979 deterministic nonce derivation | Yes |
| [`neco-argon2`](neco-argon2) | Argon2id (RFC 9106) and Blake2b password hashing and key derivation | Yes (`alloc`) |
| [`neco-base64`](neco-base64) | Standard and URL-safe Base64 encoding and decoding | Yes (`alloc`) |

### Elliptic-curve signing, key storage, and WebAssembly

| Crate | Role | `no_std` support |
| --- | --- | --- |
| [`neco-p256`](neco-p256) | NIST P-256 (secp256r1) ECDSA signing and verification with low-S normalization | Yes |
| [`neco-secp`](neco-secp) | secp256k1 BIP-340 Schnorr signing, RFC 6979 ECDSA, and Nostr protocol helpers | Yes |
| [`neco-vault`](neco-vault) | Memory-only signing vault with encrypted persistence and key zeroization | Yes (`alloc`) |
| [`neco-nostr-wasm`](neco-nostr-wasm) | WebAssembly bindings exposing signing and vault operations to JavaScript | `std` |

### Content addressing, deterministic serialization, and archives

| Crate | Role | `no_std` support |
| --- | --- | --- |
| [`neco-cid`](neco-cid) | CIDv1 computation, binary conversion, and lowercase base32 multibase encoding | Yes (`alloc`) |
| [`neco-cbor`](neco-cbor) | Strict CBOR and DAG-CBOR (DRISL) codec with tag-42 CID links and exact JSON bridge | Yes (`alloc`) |
| [`neco-car`](neco-car) | Synchronous CAR v1 reader and writer for content-addressed block archives | `std` |

Each crate's README documents its usage, feature flags, error variants, and public API.

## Documentation

Architecture, specification conformance, and assurance boundaries are documented in `docs/`:

- [Architecture and dependencies](docs/architecture.md): crate dependency graph, `no_std` and allocation boundaries, and safe Rust policy
- [Cryptographic primitives and vault](docs/cryptography.md): specification profiles, input-length bounds, signature normalization, and key zeroization
- [Content addressing and archive formats](docs/content-addressing.md): CIDv1 profile, DAG-CBOR determinism rules, exact integer JSON bridge, and CAR v1 framing
- [Assurance and security boundaries](docs/assurance.md): verified test vectors, cross-implementation checks, and explicit side-channel assessment boundaries

## Related external crates

External published crate dependencies:

- `neco-galois` from [neco-algebra](https://github.com/barineco/neco-algebra): finite-field arithmetic
- `neco-json` from [neco-parser](https://github.com/barineco/neco-parser): JSON parsing and generation with exact numeric spellings

## Verification

Run formatting, lints, default-feature tests, and full-feature tests from the repository root:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
```

## Security

See [SECURITY.md](SECURITY.md) for reporting procedures and assurance scope.

## License

[MIT License](LICENSE)
