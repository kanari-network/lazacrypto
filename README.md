# laza-crypto

Cryptographic primitives:

- `hashs` — SHA2/SHA3/SHAKE, BLAKE2/3, Keccak, RIPEMD, Argon2id password hashing/KDF
- `keys` — classical/PQC/hybrid key generation, formats & prefixes, mnemonic handling, KEM types
- `signatures` — Ed25519, secp256k1, P-256, RSA, ML-DSA, SLH-DSA, FN-DSA, ML-KEM providers, hybrid schemes, batch verification, Groth16 public inputs, zkLogin (JWT/JWKS parsing, address derivation, authenticator)

## Repository layout

- `lazacrypto/` — the `laza-crypto` Rust crate (`Cargo.toml`, `src/`, `tests/`, `benches/`, `examples/`)
- `lazacrypto-derive/` — the `lazacrypto-derive` Rust crate: leaf crate with BIP39 seed derivation, split out of `laza-crypto`'s `keys::mnemonic` (re-exported there)
- `lazacrypto-lean/` — standalone Lean 4 formalization of the model above (own Lake project, `lake build`)
- `lazacrypto-cli/` — CLI crate
- `AUDIT.md` — internal security audit findings, closure status, and accepted risks (`.cargo/audit.toml` holds the matching `cargo audit` exceptions)

Dependency versions are pinned directly in this crate's `Cargo.toml`
(no workspace inheritance).

## Compatibility note

Private keys are formatted with `lazamacro*` prefixes (e.g. `lazamacro`,
`lazamacroslh`, `lazamacrohybrid`). The legacy pre-rename `kanari*`
prefixes are no longer emitted but are still accepted on import, so
keys formatted before the rename remain valid and are re-formatted
with the new prefix. Derivation domain-separation strings are
intentionally unchanged. See `lazacrypto/src/keys/format.rs`.
