# Mockmee Packages

Rust libraries shared by the [Mockmee SDK](https://github.com/Al-User12/mockmee-sdk). The crates build together in one Cargo workspace.

| Crate | Purpose |
| --- | --- |
| `mockmee-receipt` | Parses a signed Mockmee receipt and verifies RFC 8785 canonical JSON, SHA-256, and the Ed25519 signature against a trusted issuer public key. |
| `mockmee-zcash` | Parses ZIP-321 payment requests and enforces a nonzero amount paid to a single Orchard-only Unified Address on Zcash testnet. |

## Build and check

```sh
cargo check --workspace --locked
cargo test --workspace --locked
```

Use a current stable Rust toolchain. The receipt verifier takes downloaded JSON bytes and the trusted issuer key as hex. Exchange monetary decimals as strings to keep receipt verification reproducible across languages. The Zcash crate validates payment URIs locally. The [Go backend](https://github.com/Al-User12/mockmee-backend) tracks payments through Zallet.

```rust
let request = mockmee_zcash::parse_testnet_invoice(uri)?;
println!("{} zatoshi", request.amount_zat);

let receipt = mockmee_receipt::verify(&json_bytes, trusted_public_key_hex)?;
println!("{}", receipt.sha256);
```

[JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785) · [ZIP-321](https://zips.z.cash/zip-0321)
