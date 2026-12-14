# Internal security audit — findings and closure status

Scope: the workspace (`lazacrypto`, `lazacrypto-derive`, `lazacrypto-cli`,
`lazacrypto-wasm`) as of Dec 2026. Method: `cargo audit` over the full
lockfile (275 crates), targeted manual review of signature verification,
secret handling, input validation and randomness, plus the existing
test suite (incl. proptest malformed-input corpora). This is an internal
review, **not** an independent external audit.

## Closed — fixed

| # | Finding | Resolution |
|---|---------|------------|
| M1 | `LazaSigningKey` derived `Debug`, printing the private key via `{:?}` (also reachable through `LazaKeyPair`) | Manual `Debug` impl redacting the secret (`**REDACTED**`), mirroring `keys::KeyPair`; regression test `signing_key_debug_redacts_secret` |
| L1 | fn-dsa OS-RNG bridge panics on entropy failure (`fn_dsa_provider.rs` `fill_bytes`) | Pre-flight `ensure_os_rng()` probe at the start of OS-random keygen/sign returns a recoverable `SignatureError` instead of reaching the panic path. Residual: a failure *during* an operation still panics — unavoidable through fn-dsa's infallible RNG trait, and only in an already-broken entropy environment. Accepted. |
| L2 | `cargo audit` warnings: unmaintained `chrono`, `derivative` (transitive) | Recorded per-ID in `.cargo/audit.toml` with rationale (0 vulnerabilities; `derivative` is compile-time-only via ark-crypto-primitives); plain `cargo audit` now exits clean. Revisit when the dependency graph changes. |

## Accepted by design (no change)

- CLI prints private keys to stdout on `keygen`/`from-mnemonic` and
  accepts `--private-key` via argv (visible in process listings/shell
  history). Convenience trade-off for a local CLI; a stderr warning is
  printed whenever a private key is displayed.
- Legacy `kanari*` key prefixes remain accepted on import (never
  emitted) as the migration path from pre-rename keys.
- K256/P256 verification accepts several public-key encodings
  (x-only keys are rejected as ambiguous); the SHA3-256 prehash scheme
  is laza-specific and documented in the signing modules.
- KAT fixture secrets derive from the public BIP39 test mnemonic
  (`abandon …`); documented in the test.
- Groth16 setup/prove take a caller-supplied RNG; quality is the
  caller's responsibility.
- secp256k1 recovery/BIP-340 Schnorr helpers are implemented with
  `k256` (pure Rust) and work on wasm32 as well; the former C FFI
  `secp256k1` dependency (and its wasm stubs) was removed.

## Verified sound (no findings)

- No `unsafe` in workspace `src/`; no production `unwrap`/`expect`
  outside the documented fn-dsa RNG bridge.
- Ed25519: `verify_strict` + weak-key checks in batch. ECDSA: low-S
  enforced on sign and verify; x-only keys rejected.
- Input caps everywhere: signature ≤ 64 KiB, public-key text ≤ 8 KiB,
  message ≤ 16 MiB, batch ≤ 16,384, formatted private key ≤ 128 KiB,
  SHAKE output ≤ 1 MiB, Ed25519 cache bounded (4,096 entries).
- Constant-time prefix extraction; secrets held in `Zeroizing` types
  and zeroized after use; `KeyPair`/`KemKeyPair`/`EncapsulationResult`
  `Debug` outputs redacted.
- Randomness exclusively from OS (`SysRng`/getrandom); Argon2id
  production profile 46 MiB / t=3 / p=4; JWT alg pinned to RS256 with
  fail-closed env policy; ML-KEM implicit rejection per FIPS 203.
- `cargo audit`: **0 vulnerabilities** (275 crates). `cargo clippy`
  clean at `-D warnings` (same level as CI).
