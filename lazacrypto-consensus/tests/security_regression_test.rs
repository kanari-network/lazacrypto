// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Adversarial regression tests for the consensus crate: tampering,
//! transplanted signatures, equivocation scanning, and fail-closed
//! registry paths. Every test asserts bad input is rejected
//! (Err or Ok(false)) — never accepted, never panics.

use laza_crypto::CurveType;
use lazacrypto_consensus::{
    ConsensusMessage, SignedVote, ValidatorKey, ValidatorRegistry, VoteKind, find_equivocations,
    sign_vote, verify_vote,
};

fn base_vote() -> (ValidatorKey, SignedVote) {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let msg = ConsensusMessage {
        chain_id: "laza-1".to_string(),
        kind: VoteKind::Precommit,
        height: 42,
        round: 1,
        payload_hash: [7u8; 32],
    };
    let vote = sign_vote(&key, &msg).unwrap();
    (key, vote)
}

#[test]
fn consensus_vote_every_field_is_bound() {
    let (_key, vote) = base_vote();
    assert!(verify_vote(&vote).unwrap());

    let mut v = vote.clone();
    v.message.payload_hash = [8u8; 32];
    assert!(!verify_vote(&v).unwrap());

    let mut v = vote.clone();
    v.message.height += 1;
    assert!(!verify_vote(&v).unwrap());

    let mut v = vote.clone();
    v.message.round += 1;
    assert!(!verify_vote(&v).unwrap());

    let mut v = vote.clone();
    v.message.kind = VoteKind::Prevote;
    assert!(!verify_vote(&v).unwrap());

    let mut v = vote.clone();
    v.message.chain_id = "laza-2".to_string();
    assert!(!verify_vote(&v).unwrap());

    // Signature transplanted onto another voter (same curve) fails.
    let other = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let mut v = vote.clone();
    v.voter_id = other.voter_id();
    assert!(!verify_vote(&v).unwrap());

    // Curve field inconsistent with the tagged voter id fails closed.
    let mut v = vote.clone();
    v.curve = CurveType::K256Dilithium3;
    assert!(verify_vote(&v).is_err());

    // Truncated / zeroed signature fails.
    let mut v = vote.clone();
    v.signature = vec![0u8; v.signature.len()];
    assert!(!matches!(verify_vote(&v), Ok(true)));
}

#[test]
fn equivocation_scan_excludes_invalid_votes_without_aborting() {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let m = |fill: u8| ConsensusMessage {
        chain_id: "laza-1".to_string(),
        kind: VoteKind::Precommit,
        height: 1,
        round: 0,
        payload_hash: [fill; 32],
    };
    let good_a = sign_vote(&key, &m(1)).unwrap();
    let good_b = sign_vote(&key, &m(2)).unwrap();
    let mut bad = sign_vote(&key, &m(3)).unwrap();
    bad.signature = vec![0u8; bad.signature.len()];

    let found = find_equivocations(&[good_a, good_b, bad]).unwrap();
    assert_eq!(found.len(), 1);
}

#[test]
fn registry_edge_cases_fail_closed() {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let mut reg = ValidatorRegistry::new();
    reg.register(&key, 0, None).unwrap();

    // Same public key under a different curve is a distinct voter id.
    let dil_pub = key.public_key().to_string();
    reg.register_public(CurveType::K256, &dil_pub, 0, None).unwrap();
    assert_eq!(reg.len(), 2);

    // Non-hex public keys are rejected at registration.
    assert!(reg.register_public(CurveType::K256, "not-hex-zz", 0, None).is_err());

    // Re-registering (even after revocation) is rejected.
    reg.revoke(&key.voter_id(), 1).unwrap();
    assert!(reg.register(&key, 2, None).is_err());
}

#[test]
fn registry_accepts_hybrid_validators() {
    // Hybrid public keys are `classical_hex:pqc_hex` (colon-separated);
    // registration must accept them and votes must verify end-to-end.
    for curve in [CurveType::K256Dilithium3, CurveType::Ed25519Dilithium3] {
        let key = ValidatorKey::generate(curve).unwrap();
        let mut reg = ValidatorRegistry::new();
        reg.register(&key, 0, None).unwrap();
        let msg = ConsensusMessage {
            chain_id: "laza-1".to_string(),
            kind: VoteKind::Precommit,
            height: 7,
            round: 0,
            payload_hash: [11u8; 32],
        };
        let vote = sign_vote(&key, &msg).unwrap();
        assert!(reg.verify_vote(&vote).unwrap(), "{curve} vote must verify via registry");
    }
}

#[test]
fn registry_normalizes_public_key_encoding() {
    // The same key bytes presented with different hex case or
    // surrounding whitespace must resolve to ONE voter identity:
    // registration normalizes (trim + lowercase per component), so a
    // second registration under a variant encoding is a duplicate.
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let mut reg = ValidatorRegistry::new();
    reg.register(&key, 0, None).unwrap();

    let upper = key.public_key().to_uppercase();
    assert!(reg.register_public(CurveType::Dilithium3, &upper, 1, None).is_err());
    let padded = format!("  {}  ", key.public_key());
    assert!(reg.register_public(CurveType::Dilithium3, &padded, 1, None).is_err());
    assert_eq!(reg.len(), 1);

    // A fresh registration through a variant encoding stores the
    // canonical form and verifies votes from the canonical key.
    let key2 = ValidatorKey::generate(CurveType::Ed25519).unwrap();
    let variant = format!(" {} ", key2.public_key().to_uppercase());
    reg.register_public(CurveType::Ed25519, &variant, 1, None).unwrap();
    let entry = reg.get(&key2.voter_id()).expect("canonical voter id must resolve");
    assert_eq!(entry.public_key, key2.public_key());
}

#[test]
fn registry_revoke_unknown_voter_fails() {
    let mut reg = ValidatorRegistry::new();
    assert!(reg.revoke("Dilithium3:deadbeef", 1).is_err());
    assert!(reg.get("Dilithium3:deadbeef").is_none());
    assert!(!reg.is_active("Dilithium3:deadbeef"));
}
