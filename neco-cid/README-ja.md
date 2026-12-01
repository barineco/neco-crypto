# neco-cid

[English](README.md)

neco-cid は、CID ( データのハッシュ値から作る識別子 ) のバージョン 1 である CIDv1 を計算し、その符号化と復号を行う crate です。

IPLD ( ハッシュ値による参照でデータを結ぶデータモデル ) や AT Protocol ( 分散型のソーシャルネットワークのためのプロトコル ) の処理で、CID の計算と変換に使えます。

ハッシュ値の計算 ( SHA-256 ) には [neco-sha2](../neco-sha2) を使用します。

## 特徴

- CIDv1 の計算と、バイト列との相互変換
- multibase ( 符号化の種類を先頭の 1 文字で示す文字列形式 ) との相互変換: base32 の小文字を使い、接頭辞は `b`
- 対応するコーデック ( データの形式を示す番号 ): `dag-cbor` ( 0x71 ) 、`raw` ( 0x55 )
- ハッシュ関数: SHA-256 に固定

## 使い方

### CID を計算する

```rust
use neco_cid::{Cid, Codec, Base, CidError};

fn compute_example(data: &[u8]) -> Result<String, CidError> {
    let cid = Cid::compute(Codec::DagCbor, data)?;
    Ok(cid.to_multibase(Base::Base32Lower))
    // "bafyrei..." のような、base32 の小文字による文字列
}
```

### multibase の文字列から復号する

```rust
use neco_cid::{Cid, Codec, Base, CidError};

fn decode_roundtrip(data: &[u8]) -> Result<Cid, CidError> {
    let cid = Cid::compute(Codec::Raw, data)?;
    let encoded = cid.to_multibase(Base::Base32Lower);
    Cid::from_multibase(&encoded)
}
```

### バイト列と相互に変換する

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

CIDv1 を表す構造体で、デバッグ表示、複製、等価比較と、ハッシュ表のキーとしての利用のために、次のトレイトを実装しています。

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

- `compute`: データの SHA-256 のハッシュ値から CID を作る
- `from_bytes`: バイト列から CID を復号し、CID と読み取ったバイト数を返す
- `to_bytes`: CID をバイト列に符号化する
- `to_multibase`: 指定した `Base` の形式で、CID を multibase の文字列に符号化する
- `from_multibase`: multibase の文字列から CID を復号する
- `codec`: コーデックを返す
- `digest`: SHA-256 のハッシュ値を返す

### crate の直下の関数

```rust
fn base32lower_encode(input: &[u8]) -> String
```

`base32lower_encode` は、バイト列を RFC 4648 の base32 の小文字 ( パディングなし ) で符号化します。multibase の文字列では、この符号化の結果が接頭辞 `b` に続きます。

### `Codec`

| バリアント | 値 | 説明 |
|-----------|-----|------|
| `Codec::DagCbor` | `0x71` | DAG-CBOR |
| `Codec::Raw` | `0x55` | 任意のバイト列 ( raw ) |

### `Base`

| バリアント | 接頭辞 | 説明 |
|-----------|--------------|------|
| `Base::Base32Lower` | `b` | RFC 4648 の base32 の小文字 ( パディングなし ) |

### `CidError`

| バリアント | 説明 |
|-----------|------|
| `InvalidVersion(u64)` | CID のバージョンが 1 以外 |
| `UnsupportedCodec(u64)` | コーデックの番号が 0x71 または 0x55 以外 |
| `UnsupportedHashCode(u64)` | ハッシュ関数を示す番号が SHA-256 ( 0x12 ) 以外 |
| `InvalidDigestLength` | CID が示すハッシュ値の長さが 32 バイトと異なる |
| `InvalidMultibase` | multibase の文字列の形式が不正 |
| `UnexpectedEnd` | 入力が途中で終わった |
| `VarintOverflow` | varint ( 可変長の整数 ) の値が 64 ビットの範囲を超える |
| `Hash(Sha256Error)` | SHA-256 の入力の長さが上限を超える |

## ライセンス

MIT
