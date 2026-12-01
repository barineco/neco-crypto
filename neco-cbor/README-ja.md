# neco-cbor

[English](README.md)

バイナリ直列化形式の CBOR と決定論的プロファイルの DAG-CBOR を符号化・復号する crate です。RFC 8949 と分散データモデルの規則に基づき、内容識別子付きの値を厳格に扱えます。

依存先として [neco-cid](../neco-cid) と [neco-base64](../neco-base64)、および [neco-parser](https://github.com/barineco/neco-parser) の `neco-json` を使用します。

## 特徴

- 最小依存と実行環境: `no_std` を宣言し、可変長データのみ動的確保を使用する
- 厳格な符号化と復号: 浮動小数点数と不定長項目をエラーで拒否する
- 決定論的検証: 冗長な整数表現、マップキーのテキスト限定、長さ優先の辞書順昇順、重複禁止、タグ 42 限定を `decode_dag` で検証する
- 単一値の連結復号: `decode_one` により、先頭の値 1 件と消費バイト数を取り出せる
- 正確な相互変換: `json_bridge` により、バイト列・タグ 42 リンク・64 ビット境界整数を含めて JSON 値と相互変換する

## 使い方

### CBOR デコード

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

### DAG-CBOR デコード

```rust
use neco_cbor::{decode_dag, CborValue, DecodeError};

fn decode_dag_example(bytes: &[u8]) -> Result<CborValue, DecodeError> {
    decode_dag(bytes)
}
```

### CBOR エンコード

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

### DAG-CBOR エンコード

```rust
extern crate alloc;
use neco_cbor::{encode_dag, CborValue, EncodeError};
use alloc::vec::Vec;

fn encode_dag_example(value: &CborValue) -> Result<Vec<u8>, EncodeError> {
    encode_dag(value)
}
```

### タグ 42 ( CID リンク ) の読み取り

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

### JSON と CBOR の相互変換

```rust
use neco_cbor::json_bridge::{cbor_from_json, cbor_to_json, JsonBridgeError};
use neco_json::JsonValue;

fn roundtrip(json: &JsonValue) -> Result<JsonValue, JsonBridgeError> {
    let cbor = cbor_from_json(json)?;
    cbor_to_json(&cbor)
}
```

`cbor_from_json` と `cbor_to_json` では、バイト列とタグ 42 の CID リンクを、それぞれ JSON オブジェクトで表します。

- バイト列: `$bytes` キーに Base64 文字列を持つオブジェクト
- CID リンク ( タグ 42 ): `$link` キーに multibase の CID 文字列を持つオブジェクト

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

### トップレベル関数

| 項目 | 説明 |
| --- | --- |
| `decode(input: &[u8]) -> Result<CborValue, DecodeError>` | バイト列を CBOR として復号 ( 末尾の余剰バイトを拒否 ) |
| `decode_one(input: &[u8]) -> Result<(CborValue, usize), DecodeError>` | 先頭の CBOR 値 1 件と読み取ったバイト数を返却 |
| `decode_dag(input: &[u8]) -> Result<CborValue, DecodeError>` | バイト列を DAG-CBOR として復号し、決定論的制約を検証 |
| `encode(value: &CborValue) -> Result<Vec<u8>, EncodeError>` | `CborValue` を CBOR バイト列へ符号化 |
| `encode_dag(value: &CborValue) -> Result<Vec<u8>, EncodeError>` | マップキーを正規順へ整列して DAG-CBOR バイト列へ符号化 |

### `cid_tag` モジュール

- `encode_cid_tag`: CID をタグ 42 の値に符号化する
- `decode_cid_tag`: タグ 42 の値から CID を復号する
- `decode_optional_cid_tag`: Null なら None を返し、それ以外は decode_cid_tag と同じ
- `CidTagError`: タグ 42 の値の復号に失敗した原因

### `CborValue`

この crate が扱う CBOR 値の形を表す enum。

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

- `Unsigned` と `Negative` は、整数を丸めずに保持する

#### 値取得 ( `Option` )

| 項目 | 説明 |
|------|------|
| `as_unsigned() -> Option<u64>` | 非負整数を取り出す |
| `as_negative() -> Option<i64>` | 負整数を取り出す |
| `as_bytes() -> Option<&[u8]>` | バイト列を取り出す |
| `as_text() -> Option<&str>` | 文字列スライスを取り出す |
| `as_array() -> Option<&[CborValue]>` | 配列スライスを取り出す |
| `as_map() -> Option<&[(CborValue, CborValue)]>` | マップエントリのスライスを取り出す |
| `as_tag() -> Option<(u64, &CborValue)>` | タグ番号と内部値を取り出す |
| `as_bool() -> Option<bool>` | bool を取り出す |
| `is_null() -> bool` | Null のとき true |
| `get(key: &str) -> Option<&CborValue>` | テキストキーでマップフィールドを検索する |

#### 必須フィールドアクセサ

マップでない・フィールド欠落・型不一致のとき `Err(AccessError)` を返します。

| 項目 | 説明 |
|------|------|
| `required_text(key) -> Result<&str, AccessError>` | 必須テキストフィールド |
| `required_bytes(key) -> Result<&[u8], AccessError>` | 必須バイトフィールド |
| `required_unsigned(key) -> Result<u64, AccessError>` | 必須非負整数フィールド |
| `required_negative(key) -> Result<i64, AccessError>` | 必須負整数フィールド |
| `required_bool(key) -> Result<bool, AccessError>` | 必須 bool フィールド |
| `required_array(key) -> Result<&[CborValue], AccessError>` | 必須配列フィールド |
| `required_map(key) -> Result<&[(CborValue, CborValue)], AccessError>` | 必須マップフィールド |
| `required_tag(key) -> Result<(u64, &CborValue), AccessError>` | 必須タグフィールド |

### JSON bridge ( `json_bridge` モジュール )

| 項目 | 説明 |
|------|------|
| `cbor_from_json(json: &JsonValue) -> Result<CborValue, JsonBridgeError>` | JSON 値を `CborValue` に変換する |
| `cbor_to_json(cbor: &CborValue) -> Result<JsonValue, JsonBridgeError>` | `CborValue` を JSON 値に変換する |

`cbor_from_json` は `JsonNumber` の入力表記を読み、整数の範囲を検査します。

- 10 進整数: CBOR の整数へ変換
- 対応する端点: `i64::MIN` と `u64::MAX`
- 小数部または指数部を持つ表記: `FloatNotSupported`
- 対応範囲を超える整数: `NumberOverflow`

#### `JsonBridgeError` バリアント

| バリアント | 説明 |
| --- | --- |
| `NumberOverflow` | 整数表記が対応する符号付き下限または符号なし上限を超過 |
| `NonTextMapKey` | JSON への変換時にマップキーがテキスト以外 |
| `UnsupportedTag(u64)` | JSON への変換時にタグ番号が 42 以外 |
| `Base64(neco_base64::Base64Error)` | バイト列の符号化または復号の失敗 |
| `InvalidBase64(String)` | `$bytes` オブジェクトの値が文字列以外 |
| `InvalidCidLink(String)` | `$link` の文字列またはタグ 42 の内容が不正 |
| `FloatNotSupported` | 数値表記が小数部または指数部を含む |

`Base64` バリアントでは下位のエラーを `source` メソッドで取得できます。また `cbor_to_json` は符号なし整数と負整数の全域を欠損なく JSON 値へ変換します。

### エラー型

| 項目 | 説明 |
|------|------|
| `DecodeError` | バイト位置 ( position ) と種別 ( kind ) を持つデコードエラー |
| `DecodeErrorKind` | デコード失敗の具体的な原因 ( 下記参照 ) |
| `EncodeError` | エンコードエラー ( 下記参照 ) |
| `AccessError` | フィールドアクセスエラー ( 下記参照 ) |

#### `DecodeError` のメソッド

- `new`: 種別と位置から作る
- `kind`: 失敗の種別を返す
- `position`: 失敗したバイト位置を返す

#### `DecodeErrorKind` バリアント

| バリアント | 説明 |
|-----------|------|
| `UnexpectedEnd` | 入力が途中で終了した |
| `InvalidMajorType(u8)` | 未知のメジャータイプ |
| `NestingTooDeep` | ネストが深すぎる |
| `IndefiniteLength` | 不定長アイテムは非対応 |
| `FloatNotAllowed` | 浮動小数点は非対応 |
| `UnsortedMapKeys` | DAG-CBOR のマップキーがソートされていない |
| `NonCanonicalInteger` | 整数が冗長な桁数でエンコードされている |
| `DuplicateMapKey` | マップキーが重複している |
| `TrailingContent` | CBOR 値の後に余剰バイトがある |
| `InvalidUtf8` | テキストが有効な UTF-8 でない |
| `NonTextMapKey` | DAG-CBOR モードでマップキーがテキストでない |
| `UnsupportedTag(u64)` | 非対応のタグ番号 |
| `IntegerOverflow` | 整数が対象表現の範囲を超えている |

#### `EncodeError` バリアント

| バリアント | 説明 |
|-----------|------|
| `NonTextKeyInDagMode` | DAG-CBOR モードでマップキーがテキストでない |
| `DuplicateKeyInDagMode` | DAG-CBOR モードでマップキーが重複している |
| `UnsupportedTag(u64)` | 非対応のタグ番号 |
| `InvalidTag42Payload` | タグ 42 のペイロードが `0x00` プレフィックス付きバイト列でない |
| `InvalidNegativeValue(i64)` | `Negative` の値が 0 以上になっている |

#### `AccessError` バリアント

| バリアント | 説明 |
|-----------|------|
| `NotAMap` | 値がマップでない |
| `MissingField(String)` | 指定したフィールドの欠落を示す |
| `TypeMismatch { field, expected }` | 指定したフィールドの型が期待する型と異なる |

## ライセンス

MIT
