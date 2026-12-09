# `local-verify-commons` — Local-First Privacy Address, Receipt & Recovery Verification

Permissively licensed (**MIT**), zero-custody, zero-telemetry Go library and CLI for verifying privacy-preserving addresses, hybrid post-quantum receipts, and cross-chain self-custody recovery states **entirely offline on the user's own machine** — never uploading addresses or private viewing keys to third-party web services.

## Components

- **`pkg/zecua`:** Pure-Go ZIP-316 Unified Address decoder & deterministic transparent-receiver narrower verified bit-for-bit against **60/60 official `zcash/zcash-test-vectors` Unified Address fixtures**. Preserves unknown/future receiver typecodes on parse and fails closed on unverified routes.
- **`pkg/pqc`:** Hybrid `Ed25519 + ML-DSA-65` (FIPS 204) signing/verification and `TLS 1.3 X25519MLKEM768` transport configuration.
- **`pkg/receipts`:** Offline tamper-proof receipt issuance and dual-signature verification (`Ed25519 + ML-DSA-65`).
- **`pkg/rescue`:** Zero-custody deterministic 9-verdict recovery triage engine and memo linter (catching 80-byte Bitcoin `OP_RETURN` limits, below-dust deposits, retired vaults, halted chains, and user-exercisable atomic timelock refunds).
- **`cmd/local-verify`:** Single-binary offline CLI exposing `zec-ua`, `lint-memo`, `verify-receipt`, and `triage`.

## Quick Verification

```bash
go vet ./...
go test -count=1 -v -race ./...
go build -o local-verify ./cmd/local-verify

# Example offline checks:
./local-verify lint-memo BTC "=:m:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
```

## License

MIT — see [LICENSE](./LICENSE).
