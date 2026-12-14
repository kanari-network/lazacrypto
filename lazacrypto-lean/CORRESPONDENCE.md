# Laza Crypto Lean ↔ Rust Correspondence (Phase 1-3)

This is an executable correspondence/spec artifact, not a cryptographic primitive proof and not a formal Rust↔Lean refinement proof.

## Lean model

- `LazaCrypto/Curves.lean`: `CurveType` (all 17 Rust variants incl. ML-KEM 512/768/1024 and P-384/P-521), tags/parse (incl. `ML-KEM-*` aliases), classification, security level, signing/keygen capability flags; tag injectivity and classification-partition theorems.
- `LazaCrypto/Policy.lean`: `CryptoPolicy` (`classicalAllowed`, `hybridOrPqOnly`, `pqOnly`), allow/reject theorems, permissiveness order (`PermitsLE`) with transitivity and quantum-resistance monotonicity, and the `pqOnly` characterization (`allows ↔ postQuantum ∧ ¬hybrid`).
- `LazaCrypto/Dispatch.lean`: verify/sign route model (incl. `kemEncapsulationOnly` route and `rejectedKemKey` sign route) with full route characterizations (`route = X ↔ classification predicate`).
- `LazaCrypto/TaggedAddress.lean`: canonical tagged-address render/parse model (render/parse roundtrip proof still pending a `splitOn`-append lemma).
- `LazaCrypto/Protocol.lean`: conditional acceptance theorem layer over explicit primitive assumptions, incl. soundness projections and `pqOnly` primitive pinning (pure-PQC or KEM assumption by route).
- `LazaCrypto/Primitives.lean`: concrete spec predicates (`Correct`, idealized `NoForeignSignatures`/EUF-CMA, hash injectivity) with a proved toy instance (`toySpec`, `idHashSpec`) showing the predicates are satisfiable.

## Rust anchors (behavior)

- `../src/keys.rs`: `CurveType`, tag/display/parse, `is_post_quantum`, `is_hybrid`, `security_level`.
- `../src/signatures/mod.rs`: `sign_message` (ZkLogin rejected), `verify_signature` (tagged address required), `verify_signature_with_curve` route dispatch.

## Executable correspondence checks

- `../tests/model_correspondence_test.rs`
  - classification/tag parse roundtrip/aliases
  - pqOnly decision consistency with Rust classification
- `../tests/model_dispatch_runtime_test.rs`
  - ZkLogin sign rejection
  - verify requires tagged address
  - canonical tagged-address parse roundtrip via `KeyPair::parse_tagged_address`

## Not yet proven

- Cryptographic primitive correctness/hardness (Ed25519/ECDSA/Dilithium/Falcon/SPHINCS+/zkLogin).
- Formal Rust↔Lean refinement proof (needs semantics/tooling and proof-carrying mapping).
