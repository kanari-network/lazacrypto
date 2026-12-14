# Laza Crypto Lean ↔ Rust Correspondence (Phase 1-3)

This is an executable correspondence/spec artifact, not a cryptographic primitive proof and not a formal Rust↔Lean refinement proof.

## Lean model

- `LazaCrypto/Curves.lean`: `CurveType`, tags/parse, classification, security level, signing/keygen capability flags.
- `LazaCrypto/Policy.lean`: `CryptoPolicy` (`classicalAllowed`, `hybridOrPqOnly`, `pqOnly`) and allow/reject theorems.
- `LazaCrypto/Dispatch.lean`: verify/sign route model and policy-route theorems.
- `LazaCrypto/TaggedAddress.lean`: canonical tagged-address render/parse model.
- `LazaCrypto/Protocol.lean`: conditional acceptance theorem layer over explicit primitive assumptions.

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
