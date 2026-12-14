# lazacrypto-derive

Domain-separated seed derivation from BIP39 seeds (SHAKE256), split out
of `laza-crypto`'s `keys::mnemonic` module as a leaf crate.

- `derive_mnemonic_seed(bip39_seed, label, out_len)` — deterministic seed material for any curve/algorithm
- `derive_classical_seed(bip39_seed, label)` — 32-byte classical curve seed
- `MNEMONIC_DOMAIN` — the single domain separator (`Laza-Mnemonic` — changing it is a breaking derivation change; stored private keys are unaffected)

`laza-crypto` depends on this crate and re-exports the two `derive_*`
functions through `keys::mnemonic`, so existing call sites are unchanged.
Output is byte-identical to the pre-split implementation (pinned by
reference-vector tests in `src/lib.rs`).
