# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows SemVer once released (pre-1.0, APIs may change).

## [Unreleased]

### Added

- Consensus crate (`lazacrypto-consensus`, `lazacrypto_consensus`),
  extracted from `laza-crypto` into its own workspace crate:
  post-quantum validator keys (ML-DSA/Falcon/SLH-DSA and hybrids),
  domain-separated vote messages (chain/height/round/payload binding),
  sign/verify and mixed-curve batch verification, equivocation
  evidence detection, and a validator registry with
  registration/revocation lifecycle. Generic over the trait API, so
  HSM/KMS-backed validators plug in. **Breaking:** the former
  `laza_crypto::consensus` module path is gone; depend on
  `lazacrypto-consensus` and import from `lazacrypto_consensus`.
- `Hash` derive for `CurveType` (enables map-keyed grouping by curve).

- HMAC (RFC 2104) and HKDF (RFC 5869) in `hashs::hmac`, covering every
  fixed-output hash in the crate (SHA-2 all sizes, SHA-3, Keccak,
  BLAKE2b/s, BLAKE3, RIPEMD-160) with named convenience wrappers.
  Test vectors cross-checked against RFC 4231/5869 and Python's
  stdlib `hmac`/`hashlib`.

### Changed

- Removed legacy `kanari*` private-key prefix import support
  (**breaking**): only the `lazamacro*` family is accepted now, and
  pre-rename formatted keys are rejected on import.
- Renamed the mnemonic derivation domain to `Laza-Mnemonic`
  (**breaking**: mnemonic/seed-derived keys change for every curve;
  stored private keys are unaffected). KAT fixture regenerated for
  the new domain.
- Replaced the `secp256k1` C-FFI dependency with `k256` (already a
  dependency) for ECDSA public-key recovery and BIP-340 Schnorr
  verification in `signatures::secp256k1_helpers`. The helpers now
  work on wasm32 (previously stubbed) and no C toolchain is required.
- Removed the `rust-version` (MSRV 1.100) pin from all workspace
  crates and updated dependencies to the latest versions allowed by
  the version requirements on the current toolchain. Builds are now
  verified on the rolling toolchain rather than a fixed stable MSRV;
  older stable toolchains may no longer compile the workspace.

## [0.1.0] — 2026-12-14

First public layout of the renamed `laza-crypto` workspace (formerly
`kanari-crypto` internals).

### Added

- Workspace at the repository root: `lazacrypto` (core crate),
  `lazacrypto-derive` (leaf BIP39 seed-derivation crate),
  `lazacrypto-cli`, `lazacrypto-wasm`, plus the standalone Lean 4
  project in `lazacrypto-lean/`.
- Trait-based signing API modelled on fastcrypto's:
  `SigningKey`, `VerifyingKey` (with default batch verification),
  `Authenticator`, `CryptoKeyPair`, and concrete `LazaKeyPair` /
  `LazaSigningKey` / `LazaVerifyingKey` / `LazaSignature`, so external
  signers (HSM/KMS/custom) can plug in behind the same interface.
- `lazacrypto-cli` (clap): `hash`, `keygen`, `mnemonic`,
  `from-mnemonic`, `address`, `sign`, `verify`, `derive-seed`.
  Private keys can be supplied via environment variable or file
  instead of argv, and `keygen --to-file` writes the keypair JSON to
  a file instead of printing the secret.
- `lazacrypto-wasm`: wasm-bindgen bindings for browsers
  (`hashHex`, `keygenJson`, `generateMnemonic`,
  `keypairFromMnemonicJson`, `keypairFromPrivateKeyJson`, `signHex`,
  `verifyBool`, `encapsulateJson`, `decapsulateHex`,
  `deriveSeedHex`) with a demo page covering every command.
  Default JS curve is the `K256Dilithium3` hybrid; ML-KEM
  encapsulate/decapsulate flows are included.
- ML-KEM encapsulate/decapsulate and signed encapsulation in the
  core crate (all FIPS 203 levels) and in WASM.
- Fuzz targets (`fuzz/`, cargo-fuzz): private-key import, signature
  verification, and key-format extraction entry points, plus a
  deterministic mutation harness.
- Lean 4 formal model expanded to cover all 15 Rust `CurveType`
  variants (incl. ML-KEM routes) with additional policy/dispatch
  monotonicity and characterization theorems.
- `AUDIT.md`: internal security audit findings, closure status and
  accepted risks; `.cargo/audit.toml` records the two accepted
  unmaintained-transitive-dependency warnings.

### Changed

- Private-key format prefixes renamed from the `kanari*` family to
  the `lazamacro*` family (`lazamacro`, `lazamacropqc`,
  `lazamacromldsa`, `lazamacroslh`, `lazamacrofalcon`,
  `lazamacromlkem`, `lazamacrohybrid`). Legacy `kanari*` formatted
  keys remain importable and are re-formatted with the new prefix;
  KAT fixture regenerated (derived keys/addresses unchanged).
- Lean project extracted to `lazacrypto-lean/` as its own Lake
  project (`KanariCrypto` → `LazaCrypto`); the duplicated nested
  Lean tree was removed.
- BIP39 seed derivation extracted from `keys::mnemonic` into the
  leaf crate `lazacrypto-derive`, re-exported unchanged.

### Security

- Internal audit: 0 known vulnerabilities across the lockfile
  (`cargo audit`), no `unsafe` in workspace sources, strict Ed25519
  verification, comprehensive input-size caps. Fixed a `Debug`
  secret leak in `LazaSigningKey` (now redacted, regression-tested)
  and added an OS-RNG preflight to the fn-dsa provider so entropy
  failure surfaces as an error instead of a panic. See `AUDIT.md`.
