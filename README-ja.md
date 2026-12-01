# neco-crypto

[English](README.md)

暗号学的ハッシュ、鍵導出、楕円曲線署名、内容識別子と決定論的直列化、メモリ上の鍵保管を safe Rust で実装した crate 群です。

## crate 一覧

用途に応じて、各 crate を個別に組み合わせて利用できます。

### 暗号学的ハッシュ・鍵導出・符号化

| crate | 役割 | 実行環境 |
| --- | --- | --- |
| [`neco-sha1`](neco-sha1) | 互換用途向けのハッシュ関数 | `no_std` |
| [`neco-sha2`](neco-sha2) | 256 ビットのハッシュ、認証コード、鍵導出、決定論的ノンス導出 | `no_std` |
| [`neco-argon2`](neco-argon2) | パスワードハッシュと鍵導出 | `no_std` とヒープ確保 |
| [`neco-base64`](neco-base64) | 標準および URL セーフ形式の符号化と復号 | `no_std` とヒープ確保 |

### 楕円曲線署名・鍵保管・ブラウザ向け公開

| crate | 役割 | 実行環境 |
| --- | --- | --- |
| [`neco-p256`](neco-p256) | 楕円曲線 P-256 の署名と検証 | `no_std` |
| [`neco-secp`](neco-secp) | 楕円曲線 secp256k1 の署名とイベント署名 | `no_std` |
| [`neco-vault`](neco-vault) | 署名鍵をメモリ上のみに保持する鍵保管庫 | `no_std` とヒープ確保 |
| [`neco-nostr-wasm`](neco-nostr-wasm) | JavaScript 向けに署名と鍵保管庫を公開するバインディング | 標準ライブラリ |

### 内容識別子・決定論的直列化・アーカイブ

| crate | 役割 | 実行環境 |
| --- | --- | --- |
| [`neco-cid`](neco-cid) | ハッシュに基づく識別子の計算、符号化、復号 | `no_std` とヒープ確保 |
| [`neco-cbor`](neco-cbor) | 厳格なバイナリ直列化コーデックと相互変換 | `no_std` とヒープ確保 |
| [`neco-car`](neco-car) | ルートとブロックを同期的に解析・生成するアーカイブ読み書き | 標準ライブラリ |

各 crate の使い方、feature の組み合わせ、公開 API の一覧は、各ディレクトリの README に記載しています。

## 詳細文書

全体の構成、仕様準拠の範囲、検証の境界は次の文書にまとめています。

- [構成と依存関係](docs/architecture.md): crate 間の依存方向、実行環境要件、safe Rust の方針
- [暗号プリミティブと鍵保管](docs/cryptography.md): 各暗号関数の準拠仕様、入力長の上限、署名正規化、メモリ消去
- [内容識別とアーカイブ形式](docs/content-addressing.md): 識別子プロファイル、決定論的直列化の制約、整数変換、アーカイブ構造
- [検証範囲とセキュリティ境界](docs/assurance.md): テストベクタと外部実装との照合範囲、定数時間性に関する境界

## 関連する外部 crate

外部の公開 crate への依存は次の 2 件です。

- [neco-algebra](https://github.com/barineco/neco-algebra) の `neco-galois`: 有限体の演算
- [neco-parser](https://github.com/barineco/neco-parser) の `neco-json`: 正確な数値表記を保つ JSON の解析と生成

## 検証

ワークスペース全体の書式、静的検査、標準機能および全機能でのテストは次のコマンドで実行します。

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
```

## セキュリティ

脆弱性の報告手順と保証範囲は [SECURITY.md](SECURITY.md) に記載しています。

## ライセンス

[MIT License](LICENSE)
