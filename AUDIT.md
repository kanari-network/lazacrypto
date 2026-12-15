# Internal security audit — findings and closure status

Scope: the workspace (`lazacrypto`, `lazacrypto-derive`, `lazacrypto-cli`,
`lazacrypto-wasm`, `lazacrypto-consensus`) as of Dec 2026. Method:
`cargo audit` over the full lockfile (268 crates), targeted manual review of signature verification,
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
| A2 | Follow-up audit: fn-dsa RNG bridge recorded failures only in `fill_bytes`; a path calling the fallible `try_fill_bytes` directly would not trip the discard-on-failure flag | `try_fill_bytes` now records the failure itself, covering both entry points. No behavior change on success paths; fn-dsa and signature tests pass. |
| A3 | Test-gap audit: consensus registry (`register_public`) stored the caller's raw public-key string — hex-case/whitespace variants of one key registered as distinct voters; and the earlier whole-string hex check rejected hybrid keys outright (`classical:pqc` contains `:`), so hybrid validators could not register at all | Registration now canonicalizes per `:`-separated component (trim + lowercase hex re-encode, empty components rejected), so hybrids register and verify end-to-end and encoding variants collapse to one voter identity. Regression tests: `registry_accepts_hybrid_validators`, `registry_normalizes_public_key_encoding`, `registry_revoke_unknown_voter_fails`. Also added a Unix-only CLI regression test pinning `keygen --to-file` to create the secret file at `0600`. |
| A4 | No formal (machine-checked) proofs over panic/overflow-prone pure functions; assurance rested on tests + fuzzing alone | Bounded Kani/CBMC proof harnesses (`#[cfg(kani)]`, normal builds unaffected) for `keys::format::extract_raw_key` (suffix + first-match stripped length over arbitrary bounded strings), `hashs::hmac::hkdf_expand` (output-length contract, errors before allocation), and `consensus::message::ConsensusMessage::encode` (exact length arithmetic, layout, field placement). Kani has no Windows bundle (0.68.0 is Linux/macOS only and pins nightly-2026-08-21), so proofs run in Linux CI (`.github/workflows/kani.yml`, weekly + on demand). First whole-package run compiled but was terminated (exit 143) during CBMC solving with no verdict — symbolic SHA-256 in the HKDF harness is the prime suspect; the CI matrix therefore gates the lightweight harnesses per-harness (`--harness`); the HKDF harness subsequently joined the gate with `hmac_bytes` stubbed to nondeterministic hash-length output (`#[kani::stub]`, `-Z stubbing`, plus `--no-memory-safety-checks` on its leg like encode) — the length contract depends only on block length, never hash values, while real HMAC correctness stays covered by RFC-vector unit tests. Its first gated run has now completed **VERIFIED** as well (exit status 0; peak RSS 11,845,080 KB ≈ 11.3 GiB per `/usr/bin/time -v` — close to the runner limit, which retrospectively explains the earlier kills after SSA conversion on the larger formulas). Proof inputs avoid symbolic heap objects where they dominate the formula (bounded ASCII arrays for `extract_raw_key`; a concrete chain_id for `encode`, whose symbolic-length String/Vec allocations repeatedly killed CBMC after SSA conversion): symbolic `String::from_utf8`, iterator adapters, and variable-size allocations otherwise make CBMC unwind std machinery for thousands of iterations with no verdict, drowning the properties under test. Progress: the `extract_raw_key` harness is now **VERIFIED** in CI (0 of 298 checks failed, unwinding assertions satisfied, ~14 s solver time). The consensus `encode` harness repeatedly died right after SSA conversion (~2 min in, far below its 1200 s harness timeout) even after shrinking symbolic bounds (only ~2% fewer CBMC steps — the cost is String/Vec allocator modeling in `encode()`, not data size); its CI leg therefore runs with `--no-memory-safety-checks` (assertion/overflow/unwinding checks remain; allocator memory-safety VCCs were the bulk of the formula) under kissat, with `/usr/bin/time -v` peak-RSS capture to confirm or refute the memory-blowup diagnosis. The encode leg has since completed **VERIFIED** too (concrete chain_id harness + kissat; overflow checks inside `encode()` itself pass, including the capacity-addition checks) — both gated CI harnesses are now verified, with the memory-safety-checks-off tradeoff applying to the encode leg only. |

## Accepted by design (no change)

- CLI prints private keys to stdout on `keygen`/`from-mnemonic` by
  default and accepts `--private-key` via argv (visible in process
  listings/shell history). Secure alternatives exist and are
  preferred: `--private-key-env` / `--private-key-file` for
  `sign`/`address`, `keygen --to-file` (0600) instead of stdout, and
  a stderr warning whenever a private key is displayed.
- Legacy `kanari*` key prefixes are **rejected** on import since the
  `refactor(keys): remove legacy kana* key prefixes` change; only the
  `lazamacro*` family is accepted. Pre-rename formatted keys must be
  re-exported in the current format first. (The signed-encapsulation
  domain separator in `keys::kem` still carries the old name
  `kanari-mlkem768-encap-v1`: naming only, no security impact;
  renaming it is a breaking change for stored signed encapsulations
  and should be done deliberately, if at all.)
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

- No `unsafe` in workspace `src/` outside `cfg(kani)` proof harnesses
  (ASCII-assumed `from_utf8_unchecked` in proof-only code paths that
  normal builds never compile); no production `unwrap`/`expect`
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
- `cargo audit`: **0 vulnerabilities** (268 crates); `cargo deny check`
  clean (advisories/licenses/bans/sources; duplicate crate versions
  warn-only). `cargo clippy` clean at `-D warnings` (same level as CI).
- Fuzzing: deterministic mutation harness (stable) gates every push/PR
  (50k mutated inputs); real libFuzzer/ASan now runs on Linux CI
  (`.github/workflows/fuzz.yml`, weekly + on demand) — first full run
  (run #4, commit `769dd49`): all three targets (`fuzz_import`,
  `fuzz_verify`, `fuzz_extract`) completed 180 s each with no crashes.
