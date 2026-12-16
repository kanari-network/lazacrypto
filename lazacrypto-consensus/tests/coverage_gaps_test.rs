// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Coverage for consensus paths the existing suites did not pin down:
//! batch verification with an inconsistent curve field, duplicate
//! votes in one batch, and registry identity under hex-case variants
//! of the voter id (fail-closed at the registry layer).

use laza_crypto::CurveType;
use lazacrypto_consensus::{
    ConsensusError, ConsensusMessage, ValidatorKey, ValidatorRegistry, VoteKind, sign_vote,
    verify_vote, verify_vote_batch,
};

fn sample_msg() -> ConsensusMessage {
    ConsensusMessage {
        chain_id: "laza-1".to_string(),
        kind: VoteKind::Precommit,
        height: 9,
        round: 2,
        payload_hash: [3u8; 32],
    }
}

#[test]
fn batch_rejects_vote_with_inconsistent_curve_field() {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let mut vote = sign_vote(&key, &sample_msg()).unwrap();
    // Tagged id says Dilithium3; stored curve field now disagrees.
    vote.curve = CurveType::K256;
    assert!(verify_vote_batch(std::slice::from_ref(&vote)).is_err());
}

#[test]
fn batch_accepts_duplicate_same_vote() {
    // No deduplication contract: the same signed vote twice verifies
    // twice. (Quorum/dedupe policy belongs to the caller/registry.)
    let key = ValidatorKey::generate(CurveType::FnDsa512).unwrap();
    let vote = sign_vote(&key, &sample_msg()).unwrap();
    assert!(verify_vote_batch(&[vote.clone(), vote]).unwrap());
}

#[test]
fn registry_rejects_uppercase_hex_voter_id_fail_closed() {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let mut reg = ValidatorRegistry::new();
    reg.register(&key, 0, None).unwrap();

    let vote = sign_vote(&key, &sample_msg()).unwrap();
    let (curve, pubhex) = vote.voter_id.split_once(':').unwrap();
    let mut variant = vote.clone();
    variant.voter_id = format!("{curve}:{}", pubhex.to_uppercase());

    // Direct verification decodes hex case-insensitively and accepts...
    assert!(verify_vote(&variant).unwrap());
    // ...but the registry keys voters by canonical tagged id, so the
    // variant identity is unknown there and fails closed.
    assert!(matches!(reg.verify_vote(&variant), Err(ConsensusError::UnknownValidator(_))));
    // The canonical vote still verifies through the registry.
    assert!(reg.verify_vote(&vote).unwrap());
}
