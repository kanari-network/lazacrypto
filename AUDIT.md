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
| M2 | `JwtAuth` derived `Debug`, rendering the zkLogin `salt` (the unlinkability secret) into logs | Manual `Debug` impl redacting `salt`; regression test `jwt_auth_debug_redacts_salt`. Also: CLI keygen `--to-file` now creates the file with `0600` from the start (no world-readable window), and HMAC pads are zeroized after use. |
| L1 | fn-dsa OS-RNG bridge panics on entropy failure (`fn_dsa_provider.rs` `fill_bytes`) | The bridge now records any draw failure in a `failed` flag (zero-filling to satisfy the infallible trait), and keygen/sign check the flag afterwards and return a recoverable `SignatureError`, discarding all output produced from incomplete randomness. No panic path remains. |
| L2 | `cargo audit` warnings: unmaintained `chrono`, `derivative` (transitive) | Recorded per-ID in `.cargo/audit.toml` with rationale (0 vulnerabilities; `derivative` is compile-time-only via ark-crypto-primitives); plain `cargo audit` now exits clean. Revisit when the dependency graph changes. `cargo deny check` is gated by `deny.toml` (same `derivative` ignore; permissive license allow-list; duplicate crate versions warn-only) and runs in CI alongside `cargo audit`. |
| L3 | `verify_password` accepted PHC strings with unbounded Argon2 parameters (crafted `m=`/`t=` could force huge allocation/CPU) | PHC parameter caps enforced before verification (m ≤ 256 MiB, t ≤ 12, p ≤ 16 — generous multiples of the production profile); regression test with tampered parameter strings. |
| A1 | Delta audit (consensus module): `find_equivocations` re-verified both signatures for every pair (O(n²) verifications on untrusted vote sets, and one invalid vote aborted the whole scan); registry accepted non-hex public keys | `find_equivocations` now verifies each vote exactly once and excludes invalid votes before pairing; `register_public` rejects non-hex public keys. Regression tests added. |

## Accepted by design (no change)

- CLI prints private keys to stdout on `keygen`/`from-mnemonic` by
  default and accepts `--private-key` via argv (visible in process
  listings/shell history). Secure alternatives exist and are
  preferred: `--private-key-env` / `--private-key-file` for
  `sign`/`address`, `keygen --to-file` (0600) instead of stdout, and
  a stderr warning whenever a private key is displayed.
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
