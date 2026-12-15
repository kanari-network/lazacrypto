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
