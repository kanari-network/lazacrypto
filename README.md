# laza-crypto

Cryptographic primitives:

- `hashs` — SHA2/SHA3/SHAKE, BLAKE2/3, Keccak, RIPEMD, Argon2id password hashing/KDF, HMAC + HKDF (all hash sizes)
- `keys` — classical/PQC/hybrid key generation, formats & prefixes, mnemonic handling, KEM types
- `signatures` — Ed25519, secp256k1, P-256/P-384/P-521, RSA, ML-DSA, SLH-DSA, FN-DSA, ML-KEM providers, hybrid schemes, batch verification, Groth16 public inputs, zkLogin (JWT/JWKS parsing, address derivation, authenticator)
- `lazacrypto-consensus/` — post-quantum validator keys, domain-separated votes (sign/verify/batch), equivocation evidence, and the validator registry (separate crate, depends on `laza-crypto`)

## Why split out of kanari-crypto?

This code was developed out of `kanari-crypto` (inside kanari-sdk)
into `laza-crypto`. The kanari-crypto lineage has been in active
development and use (via kanari-sdk) for over three years; the split
lets the cryptographic primitives evolve independently of the SDK:
develop, test, and release the crypto layer on its own
cadence, and reuse it from other consumers (CLI, WASM/web apps,
other services) without dragging SDK product concerns (keystore,
wallet, backup, audit log) along. Compatibility-critical wire
formats are preserved (or accepted in legacy form on import — see
the Compatibility note below) so the split does not strand keys
produced before it.

## Repository layout

- `lazacrypto/` — the `laza-crypto` Rust crate (`Cargo.toml`, `src/`, `tests/`, `benches/`, `examples/`)
- `lazacrypto-derive/` — the `lazacrypto-derive` Rust crate: leaf crate with BIP39 seed derivation, split out of `laza-crypto`'s `keys::mnemonic` (re-exported there)
- `lazacrypto-consensus/` — the `lazacrypto-consensus` Rust crate: post-quantum consensus signing (validator keys, domain-separated votes, batch verification, equivocation evidence, validator registry), split out of `laza-crypto` into its own crate
- `lazacrypto-lean/` — standalone Lean 4 formalization of the model above (own Lake project, `lake build`)
- `lazacrypto-cli/` — CLI crate
- `SECURITY.md` ? security posture, verification layers, and explicit assumptions/limits (FN-DSA draft, side-channel boundary, Kani bounds)
- `AUDIT.md` — internal security audit findings, closure status, and accepted risks (`.cargo/audit.toml` holds the matching `cargo audit` exceptions)
- `STANDARDS.md` — workspace conventions (module layout, dependency direction, safety invariants, quality gates) that keep the crates consistent and reusable

Shared dependency versions for the satellite crates
(`lazacrypto-derive`, `lazacrypto-consensus`, `lazacrypto-cli`,
`lazacrypto-wasm`) are
declared once in the root `[workspace.dependencies]`; the core
`laza-crypto` crate pins its own dependency list directly.

## Compatibility note

Private keys are formatted with `lazamacro*` prefixes (e.g. `lazamacro`,
`lazamacroslh`, `lazamacrohybrid`). The legacy pre-rename `kanari*`
prefixes are no longer accepted on import (removed in
`refactor(keys): remove legacy kana* key prefixes`): keys formatted
before the rename are rejected and must be re-exported in the current
format first. The mnemonic derivation domain is `Laza-Mnemonic` (breaking vs. the
pre-rename derivation: mnemonic-derived keys change; stored private
keys are unaffected). See
`lazacrypto/src/keys/format.rs` and `lazacrypto-derive/src/lib.rs`.
