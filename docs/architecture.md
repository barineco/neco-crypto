# 構成と依存関係

[neco-crypto の概要](../README-ja.md)

このリポジトリは、暗号学的ハッシュ、符号化、楕円曲線署名、鍵保管、内容識別子および決定論的直列化を担う 11 の Rust crate を、一方向の非巡回依存に配置して提供します。各 crate は個別に公開できる独立性を保ちます。

## 依存の向き

各 crate 間の依存関係は次のとおりです。

```mermaid
graph LR
    SHA1["neco-sha1"]
    SHA2["neco-sha2"]
    B64["neco-base64"]
    GAL["neco-galois (外部)"]
    JSON["neco-json (外部)"]

    ARGON["neco-argon2"]
    P256["neco-p256"]
    SECP["neco-secp"]
    VAULT["neco-vault"]
    WASM["neco-nostr-wasm"]

    CID["neco-cid"]
    CBOR["neco-cbor"]
    CAR["neco-car"]

    B64 --> ARGON
    SHA2 --> P256
    GAL --> P256
    SHA2 --> SECP
    B64 --> SECP
    GAL --> SECP
    JSON --> SECP
    SECP --> VAULT
    ARGON --> VAULT
    SHA2 --> VAULT
    SECP --> WASM
    VAULT --> WASM
    JSON --> WASM

    SHA2 --> CID
    CID --> CBOR
    B64 --> CBOR
    JSON --> CBOR
    CID --> CAR
    CBOR --> CAR
```

最下層には外部依存を持たず単独で完結する基礎 3 crate を置き、その上に楕円曲線署名・鍵保管系と内容識別子・アーカイブ系を独立した枝として構成しています。

基礎 3 crate の内訳は次のとおりです。

- `neco-sha1`: 互換用途のハッシュ
- `neco-sha2`: 256 ビットのハッシュと鍵導出
- `neco-base64`: 符号化と復号

## 実行環境要件とメモリ割り当て

全 11 crate のライブラリ本体 ( `src/` 配下 ) は安全 Rust のみで構成しています ( メモリ消去検査のテスト用アロケータを除く )。各 crate の版と最小の実行環境要件は次のとおりです。

```text
neco-sha1        0.2.0  no_std (core のみ、固定長スタック実装)
neco-sha2        0.2.0  no_std (core のみ、Prk::expand のみ alloc)
neco-base64      0.2.0  no_std + alloc
neco-argon2      0.2.0  no_std + alloc (既定: std, phc, getrandom)
neco-p256        0.2.0  no_std (core のみ、hex 変換のみ alloc)
neco-secp        0.2.0  no_std (core のみ、Nostr 機能は feature で追加)
neco-vault       0.2.0  no_std + alloc
neco-nostr-wasm  0.2.0  std + wasm-bindgen
neco-cid         0.3.0  no_std + alloc (依存: neco-sha2)
neco-cbor        0.2.2  no_std + alloc (依存: neco-cid, neco-base64, neco-json)
neco-car         0.2.0  std (依存: neco-cid, neco-cbor)
```

## 乱数源の差し替え

鍵生成、署名、ソルト生成、暗号化を行う crate では、OS の乱数源を使う通常 API に加え、呼び出し側から乱数バイト供給関数を受け取る `_with_rng` 系 API を備えています。乱数源が失敗を返した場合、渡されたエラーを呼び出し元へ返します ( 下位クレートの失敗型を自クレートのエラー型へ包んで返す API を含む )。
