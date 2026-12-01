# neco-car

[English](README.md)

neco-car は、CAR v1 形式のファイルを解析し、書き出すための crate です。

CAR ( Content Addressable aRchive ) は、データのブロックを、そのハッシュ値から作る識別子と組にして並べ、一つのファイルにまとめる形式です。

IPFS ( 分散型のファイル共有のプロトコル ) や IPLD ( ハッシュ値による参照でデータを結ぶデータモデル ) では、この識別子を CID と呼び、CAR をデータの受け渡しに使います。

ヘッダーと CID の符号化と復号には、次の crate を使います。

- [neco-cbor](../neco-cbor): ヘッダーの復号と符号化。ヘッダーの形式は DAG-CBOR ( CBOR というバイナリ形式に、タグ 42 で CID を表すなどの制約を加えた形式 )
- [neco-cid](../neco-cid): CID の解析と、書き出し時のバイト列への変換

## 特徴

- CAR v1 ファイルの解析: 長さを varint ( 可変長の整数 ) で前置した DAG-CBOR のヘッダーと、同じく長さを前置したセクションの列を読む。各セクションは、CID とデータから成る一つのブロックを収める
- CAR v1 ファイルの書き出し: ルートの CID の列と、CID とデータの組の列から、ファイルのバイト列を作る
- 失敗の型: 解析と書き出しの全ての失敗を、原因ごとの `CarError` のバリアントで返す
- 全て safe Rust ( `unsafe` ブロックを使わない Rust のコード ) で実装

## 使い方

### CAR v1 ファイルを解析する

```rust
use neco_car::{parse_v1, CarError};

fn root_count(bytes: &[u8]) -> Result<usize, CarError> {
    let car = parse_v1(bytes)?;
    Ok(car.roots().len())
}
```

### 所有権を移してルートとブロックを取り出す

```rust
use neco_car::CarV1;
use neco_cid::Cid;

fn decompose(car: CarV1) -> (Vec<Cid>, Vec<(Cid, Vec<u8>)>) {
    let (roots, blocks) = car.into_parts();
    let blocks = blocks.into_iter().map(|entry| entry.into_parts()).collect();
    (roots, blocks)
}
```

### CAR v1 ファイルを書き出す

```rust
use neco_car::write_v1;
use neco_cid::{Cid, Codec};

fn write_single_block(data: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    let root = Cid::compute(Codec::Raw, data)?;
    Ok(write_v1(&[root.clone()], &[(root, data)])?)
}
```

## API

### crate の直下の関数

```rust
fn parse_v1(input: &[u8]) -> Result<CarV1, CarError>
fn write_v1(roots: &[Cid], blocks: &[(Cid, &[u8])]) -> Result<Vec<u8>, CarError>
```

- `parse_v1`: バイト列を CAR v1 ファイルとして解析する
- `write_v1`: ルートとブロックを CAR v1 ファイルのバイト列に符号化する

### `CarV1`

解析済みの CAR v1 ファイルを表す構造体です。

| メソッド | 説明 |
|---------|------|
| `roots() -> &[Cid]` | ヘッダーが宣言するルートの CID のスライス |
| `blocks() -> &[CarEntry]` | ファイルの全てのブロックのスライス |
| `into_parts() -> (Vec<Cid>, Vec<CarEntry>)` | 所有権を移して、ルートとブロックを返す |

### `CarEntry`

CAR v1 ファイルの中の 1 ブロックを表す構造体です。

| メソッド | 説明 |
|---------|------|
| `cid() -> &Cid` | このブロックを識別する CID |
| `data() -> &[u8]` | ブロックのデータのバイト列 |
| `into_parts() -> (Cid, Vec<u8>)` | 所有権を移して、CID とデータを返す |

### `CarError`

| バリアント | 説明 |
|-----------|------|
| `UnexpectedEnd` | 入力が途中で終わった |
| `VarintOverflow` | varint が 10 バイトを超えて続いた |
| `InvalidHeader(DecodeErrorKind)` | DAG-CBOR のヘッダーの復号に失敗した |
| `HeaderNotMap` | ヘッダーが CBOR のマップ以外の値 |
| `MissingHeaderField(&'static str)` | 必須のヘッダーフィールド ( version または roots ) が無い。または、バージョンの値が符号なし整数以外 |
| `UnsupportedVersion(u64)` | CAR のバージョンが 1 以外 |
| `RootsNotArray` | `roots` フィールドの値が CBOR の配列以外 |
| `InvalidRootCid(CidError)` | ルートの CID の解析に失敗した |
| `InvalidBlockCid(CidError)` | ブロックの CID の解析に失敗した |
| `BlockLengthMismatch` | ブロック内の CID の長さがセクションの長さを超えた場合のエラー。現在の入力処理では未使用 |
| `EmptySection` | ブロックのセクションの長さが 0 |
| `InvalidCidLink` | ルートの要素がタグ付きの値以外。タグ 42 以外のタグ、先頭が 0x00 以外のタグ 42 のペイロード、バイト列以外のタグ 42 のペイロードは、ヘッダーの復号の段階で `InvalidHeader(UnsupportedTag(_))` になる |
| `HeaderEncode(EncodeError)` | 書き出し時に、DAG-CBOR のヘッダーの符号化に失敗した |

## ライセンス

MIT
