# Security Policy

## Status

This repository has **internal hardening and verification**, not a claim of
absolute safety. It is suitable for continued development and review; use in
high-risk / real-value deployments should include an independent external
audit.

## Verification layers (current)

- **Tests:** unit, property/proptest, Wycheproof/KAT vectors, security
  regression suites, consensus/CLI/WASM tests (`cargo test --workspace`).
- **Static/lint:** `cargo fmt --check`, `cargo clippy --workspace --all-targets
--all-features -- -D warnings`, `#![deny(unsafe_code)]` at every crate root
  (exceptions are locally allow-listed `cfg(kani)` harnesses / env-mutating
  tests with SAFETY comments).
- **Dependencies:** `cargo audit` and `cargo deny check` in CI (policy in
  `deny.toml`).
- **Fuzz/mutation:** deterministic mutation harness in CI; libFuzzer targets
  (`fuzz_import`, `fuzz_verify`, `fuzz_extract`) run on Linux (weekly/manual).
- **Formal/model checks (bounded):** Kani/CBMC harnesses in CI for selected
  small pure functions (see `AUDIT.md` A4 for the exact list, bounds, and
  tradeoffs). Lean model builds separately (`lazacrypto-lean/`).

## Explicit design choices (intentional, spec-locked by code/tests)

- **ECDSA prehash (K256/P256/P384/P521):** messages are hashed with SHA3-256 and
  the digest is signed/verified via the ECDSA prehash API (no second
  curve-native hash). This is a LazaCrypto-specific scheme, marked
  `LAZA-SPECIFIC` in code and covered by signature tests.
- **Address derivation / tagged addresses:** derived per the crate's address
  helpers (`0x` + SHA3-256 over the scheme-defined bytes) and parsed by
  `CurveType`/tagged-address rules; behavior is locked by key/signature tests.
- **Domain separation / wire format:** domain strings and prefixes are part of
  the format; breaking changes are documented in `CHANGELOG.md` and `AUDIT.md`
  and require KAT regeneration.

## Assumptions and limits

- **FN-DSA (Falcon) is draft-based:** the `fn-dsa` implementation follows the
  FIPS 206 draft (pre-standard) via the upstream crate, not a final FIPS 206
  standard. Treat as interoperable only within the pinned implementation/version
  and revalidate when the standard/crate finalizes.
- **Side-channel resistance is not fully proven end-to-end:** secret material is
  kept in `Zeroizing` containers and sensitive comparisons use constant-time
  checks where implemented (`subtle` / format checks). The Lean model
  `lazacrypto-lean/LazaCrypto/SideChannel.lean` formally proves an _abstract_
  fixed-work comparison property (same step count for same-length inputs; same
  decision as equality) vs a leaking early-return comparator — but this is a
  model of control shape only, **not** a proof of compiled Rust/LLVM/CPU timing
  behavior or of upstream crates. A manual, non-gating sanity check exists
  (`lazacrypto/examples/ct_sanity.rs`, workflow `ct-sanity.yml`, workflow_dispatch
  only) for observing release-binary timing on a target; it is observational, not
  a proof. A manual multi-target run (ubuntu/windows/macos) produced close medians
  for match/early-diff/late-diff/no-match cases, but this is not a constant-time
  proof and does not cover upstream crate behavior. Upstream crate constant-time
  behavior remains outside this repo's formal proof scope. Do not assume this
  crate alone provides certified side-channel resistance.
- **Kani proofs are bounded:** they prove stated properties within modeled bounds
  and harness assumptions; some legs disable memory-safety checks or stub hash
  bodies for feasibility (documented in `AUDIT.md` A4). They do not prove full
  functional correctness of cryptographic primitives.
- **No third-party audit:** findings to date are internal (`AUDIT.md`).

## Reporting

For security issues, prefer a private report to the maintainers rather than a
public issue. Include reproduction details, affected curve/algorithm, and impact.
