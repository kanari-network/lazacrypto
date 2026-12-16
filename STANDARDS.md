# LazaCrypto standards

How this workspace is organized, so new code and new crates follow the
same rules and everything stays reusable. If a change seems to conflict
with this document, update the document deliberately in the same commit.

## Workspace and dependency direction

- Members: `lazacrypto` (core), `lazacrypto-consensus`, `lazacrypto-derive`,
  `lazacrypto-cli`, `lazacrypto-wasm`. Lean (`lazacrypto-lean/`) and fuzz
  (`fuzz/`) are deliberately outside the Cargo workspace.
- Direction is acyclic and leaf-first: `lazacrypto-derive` depends on
  nothing in-workspace; `laza-crypto` depends on it; frontends
  (cli/wasm/consensus) depend on core (+derive). Never create a cycle —
  helpers needed by several crates go in the lowest crate that can host
  them without referencing higher-level types.
- Satellite crates inherit shared metadata/deps from root
  `[workspace.package]` / `[workspace.dependencies]`; the core crate keeps
  its own direct dependency list (deliberate exemption, noted in the root
  manifest).
- Every member crate carries `description`, `categories`, and `keywords`
  in its manifest, a crate-level rustdoc page (`src/lib.rs`), and a
  `README.md`.

## Module and file layout

- One responsibility per file. A module with submodules is a named file
  plus a same-named directory (`keys/classical.rs` + `keys/classical/`):
  the named file holds shared types/helpers and re-exports; subfiles are
  split by task (e.g. `generate.rs` vs `import.rs`). Crate roots are
  `lib.rs`; top-level directory modules that predate this rule
  (`signatures.rs`, `hashs.rs`, `zk.rs` after conversion) follow it too.
- Public paths are stable: restructures move code behind re-exports or
  shim modules, they do not rename public items silently.
- Visibility is minimal: internals are `pub(super)`/`pub(crate)` in
  crate-private modules (`signatures/providers/`, per-family helpers);
  `pub` is reserved for the intended API surface.
- Naming follows the types: canonical curve spellings come from
  `CurveType`'s `Display`/`FromStr` in core (frontends share the error
  list via `lazacrypto_derive::CURVE_NAMES`); algorithm name parsing is
  `HashAlgorithm::from_str` in core — frontends wrap, never re-map.

## Safety invariants

- `#![deny(unsafe_code)]` at every crate root. The only exceptions are
  locally allow-listed spots with a SAFETY comment: `cfg(kani)` proof
  harnesses and tests that mutate process env.
- No `unwrap`/`expect`/`panic!` on production paths that touch
  untrusted input (tests and doctests exempt). Fallible APIs return the
  crate's `thiserror` enum (`KeyError`, `SignatureError`,
  `ConsensusError`, `HmacError`).
- Secrets live in `Zeroizing` containers, are zeroized after use, and
  are never printed by `Debug` (redacted impls, regression-tested).
  Prefix/format checks on secret material are constant-time where the
  comparison touches secret bytes (see `keys::format`).
- All parsers/validators fail closed: empty batches, unknown curves,
  revoked/unknown voters, and oversized inputs are errors, never
  silently accepted. Input caps are centralized in
  `signatures::validation`.

## Cryptography rules

- Algorithms follow their FIPS parameters exactly; deviations are
  documented at the function (e.g. laza's SHA3-256 ECDSA prehash,
  `verify_strict` Ed25519) and never introduced silently.
- Domain separation strings are part of the wire format: changing one
  is a breaking change that must be called out in `CHANGELOG.md` and
  `AUDIT.md`, with KAT fixtures regenerated.
- New parsers/import paths ship with adversarial tests in the same
  commit (see `security_regression_test.rs` suites and the
  `tests/key/import_policy.rs` corpus properties).

## Quality gates (CI)

Every push/PR runs: `cargo fmt --check`, `cargo clippy -D warnings`,
workspace tests (Ubuntu + Windows), `cargo audit`, `cargo deny check`,
WASM builds (web + nodejs) with a Node smoke test, and the deterministic
mutation harness on Linux. Weekly/on-demand: libFuzzer (`fuzz.yml`),
Kani proofs (`kani.yml` — bounded, per-harness; see `AUDIT.md` A4 for
the current harness list and tradeoffs), and the Lean model build.
`AUDIT.md` is the living record of findings and accepted risks; new
security-relevant decisions get a row there in the same change.
