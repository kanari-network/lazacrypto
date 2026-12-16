# lazacrypto-consensus

Post-quantum consensus signing for [laza-crypto](../lazacrypto): validator
keys, domain-separated vote messages, mixed-curve batch verification,
equivocation (double-signing) evidence, and a validator registry with
registration/revocation lifecycle. Split out of `laza-crypto` into its own
crate so consumers that only need the crypto primitives don't pull in the
consensus layer, and vice versa.

## Dependency

```toml
[dependencies]
lazacrypto-consensus = { path = "../lazacrypto-consensus" }
laza-crypto = { path = "../lazacrypto" }
```

## Example

```rust
use laza_crypto::CurveType;
use lazacrypto_consensus::{
    ConsensusMessage, ValidatorKey, ValidatorRegistry, VoteKind, sign_vote,
};

let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
let msg = ConsensusMessage {
    chain_id: "laza-1".to_string(),
    kind: VoteKind::Precommit,
    height: 42,
    round: 0,
    payload_hash: [7u8; 32],
};
let vote = sign_vote(&key, &msg).unwrap();

let mut registry = ValidatorRegistry::new();
registry.register(&key, 42, Some("validator-1".to_string())).unwrap();
assert!(registry.verify_vote(&vote).unwrap());
```

## Model in one paragraph

A validator is identified by its tagged address (`Curve:public-key`).
Signing operates on the canonical encoding of a `ConsensusMessage`
(domain-separated with `LAZA-CONSENSUS-V1`, length-prefixed chain id,
kind/height/round/payload bound into the signed bytes), so a signature
cannot be replayed across chains, heights, rounds, or payloads. The same
`laza_crypto` signing/verification traits work here directly, so
HSM/KMS-backed validators plug in without touching verification logic.

Curve guidance: prefer pure post-quantum curves for new validator sets
(ML-DSA-65 `Dilithium3` is the balanced default; Falcon-512 has the
smallest signatures and fastest verification). Hybrid curves ease
transition from classical validator keys. ML-KEM keys encapsulate and
cannot sign; ZkLogin is a session identity, not a validator key. See the
crate-level rustdoc for the full model and API index.
