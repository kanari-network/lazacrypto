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

#[test]
fn empty_chain_id_vote_roundtrips() {
    let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let msg = ConsensusMessage {
        chain_id: String::new(),
        kind: VoteKind::Proposal,
        height: 0,
        round: 0,
        payload_hash: [0u8; 32],
    };
    let vote = sign_vote(&key, &msg).unwrap();
    assert!(verify_vote(&vote).unwrap());
}

#[test]
fn validator_key_from_mnemonic_roundtrips_and_wrong_curve_import_fails() {
    use laza_crypto::keys::generate_mnemonic;

    let phrase = generate_mnemonic(12).unwrap();
    let a = ValidatorKey::from_mnemonic(&phrase, CurveType::Dilithium3).unwrap();
    let b = ValidatorKey::from_mnemonic(&phrase, CurveType::Dilithium3).unwrap();
    assert_eq!(a.voter_id(), b.voter_id());

    // A Dilithium3 formatted private key must not import as Falcon-512
    // (different provider prefix and secret size fail closed).
    let dil = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
    let priv_hex = dil.keypair().wallet_keypair().export_private_key_secure().to_string();
    assert!(ValidatorKey::from_private_key(&priv_hex, CurveType::FnDsa512).is_err());
    // ...but imports cleanly under its own curve.
    let reimported = ValidatorKey::from_private_key(&priv_hex, CurveType::Dilithium3).unwrap();
    assert_eq!(reimported.voter_id(), dil.voter_id());
}

#[test]
fn registry_rejects_uppercase_hybrid_variant_as_duplicate() {
    let key = ValidatorKey::generate(CurveType::K256Dilithium3).unwrap();
    let mut reg = ValidatorRegistry::new();
    reg.register(&key, 0, None).unwrap();

    // Hybrid public keys are `classical:pqc`; uppercase variants of
    // either component normalize to the same voter identity.
    let upper = key.public_key().to_uppercase();
    assert!(reg.register_public(CurveType::K256Dilithium3, &upper, 1, None).is_err());
    assert_eq!(reg.len(), 1);
}
