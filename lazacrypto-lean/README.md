# lazacrypto-lean

Lean 4 formal specification model for the Rust `laza-crypto` crate
(repository root, `../Cargo.toml`). This Lake project is independent of
the Rust crate: it has its own `lakefile.toml`, `lean-toolchain`, and
build.

- `LazaCrypto/` — Curves, Policy, Dispatch, TaggedAddress, Protocol, Primitives
- `CORRESPONDENCE.md` — mapping between the Lean model and Rust behavior
- `FORMAL_VERIFICATION_PLAN.md` — formalization plan and exit criteria

Build:

```bash
lake build
```
