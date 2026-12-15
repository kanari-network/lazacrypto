// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Signing and verification of consensus votes.

use std::collections::HashMap;

use laza_crypto::keys::{CurveType, KeyPair};
use laza_crypto::signatures::{
    BatchVerificationItem, LazaKeyPair, LazaSignature, SigningKey, VerifyingKey,
    verify_batch_with_curve, verify_signature,
};

use super::error::ConsensusError;
use super::keys::ValidatorKey;
use super::message::ConsensusMessage;

/// Owned batch-verification items grouped by curve:
/// `(bare public key, encoded message, signature)`.
type VoteBatchGroup = Vec<(String, Vec<u8>, Vec<u8>)>;

/// A signed consensus vote.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedVote {
    /// Voter identity: tagged address (`Curve:public-key`).
    pub voter_id: String,
    /// Curve of the voter's key.
    pub curve: CurveType,
    /// The signed message.
    pub message: ConsensusMessage,
    /// Raw signature bytes over `message.encode()`.
    pub signature: Vec<u8>,
}

/// Sign `message` with a validator key.
pub fn sign_vote(
    key: &ValidatorKey,
    message: &ConsensusMessage,
) -> Result<SignedVote, ConsensusError> {
    let signature = key.keypair().signing_key().sign(&message.encode())?;
    Ok(SignedVote {
        voter_id: key.voter_id(),
        curve: key.curve_type(),
        message: message.clone(),
        signature: signature.into_bytes(),
    })
}

/// Sign a consensus message with any [`SigningKey`] (e.g. an HSM-backed
/// key). Returns the raw signature bytes.
pub fn sign_consensus_message<S: SigningKey>(
    signing_key: &S,
    message: &ConsensusMessage,
) -> Result<S::Signature, ConsensusError> {
    Ok(signing_key.sign(&message.encode())?)
}

/// Verify a signed vote (tagged-address dispatch, strict semantics).
pub fn verify_vote(vote: &SignedVote) -> Result<bool, ConsensusError> {
    // The stored curve must agree with the tagged voter id, otherwise
    // the vote is internally inconsistent (fail closed).
    match KeyPair::parse_tagged_address(&vote.voter_id) {
        Some((curve, _)) if curve == vote.curve => {}
        _ => return Err(ConsensusError::InvalidInput("voter curve mismatch".to_string())),
    }
    Ok(verify_signature(&vote.voter_id, &vote.message.encode(), &vote.signature)?)
}

/// Verify a consensus message signature with any [`VerifyingKey`].
pub fn verify_consensus_message<V: VerifyingKey>(
    verifying_key: &V,
    message: &ConsensusMessage,
    signature: &V::Signature,
) -> Result<bool, ConsensusError> {
    Ok(verifying_key.verify(&message.encode(), signature)?)
}

/// Batch-verify votes, grouped by curve (parallel per group via
/// `verify_batch_with_curve`). Empty input is an error (fail-closed,
/// matching the rest of laza's batch APIs). Encoded messages are
/// materialized owned per group because batch items borrow them.
pub fn verify_vote_batch(votes: &[SignedVote]) -> Result<bool, ConsensusError> {
    if votes.is_empty() {
        return Err(ConsensusError::InvalidInput("empty vote batch".to_string()));
    }
    let mut groups: HashMap<CurveType, VoteBatchGroup> = HashMap::new();
    for vote in votes {
        let (curve, public_part) = KeyPair::parse_tagged_address(&vote.voter_id)
            .ok_or_else(|| ConsensusError::InvalidInput("voter id is not tagged".to_string()))?;
        if curve != vote.curve {
            return Err(ConsensusError::InvalidInput("voter curve mismatch".to_string()));
        }
        groups.entry(curve).or_default().push((
            public_part,
            vote.message.encode(),
            vote.signature.clone(),
        ));
    }

    for (curve, items) in &groups {
        let batch_items: Vec<BatchVerificationItem<'_>> = items
            .iter()
            .map(|(pubkey, msg, sig)| BatchVerificationItem::new(pubkey, msg, sig))
            .collect();
        if !verify_batch_with_curve(&batch_items, *curve)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verify a vote through a trait keypair (software keys).
pub fn verify_vote_with_keypair(
    keypair: &LazaKeyPair,
    vote: &SignedVote,
) -> Result<bool, ConsensusError> {
    if keypair.wallet_keypair().tagged_address() != vote.voter_id {
        return Err(ConsensusError::InvalidInput("keypair does not match voter".to_string()));
    }
    let sig = LazaSignature::from_bytes(vote.signature.clone());
    Ok(keypair.verifying_key().verify(&vote.message.encode(), &sig)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::VoteKind;

    fn msg() -> ConsensusMessage {
        ConsensusMessage {
            chain_id: "laza-1".to_string(),
            kind: VoteKind::Precommit,
            height: 42,
            round: 1,
            payload_hash: [7u8; 32],
        }
    }

    #[test]
    fn vote_roundtrip_and_binding() {
        let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
        let vote = sign_vote(&key, &msg()).unwrap();
        assert!(verify_vote(&vote).unwrap());

        // Different payload, height, or chain must not verify.
        let mut tampered = vote.clone();
        tampered.message.payload_hash = [9u8; 32];
        assert!(!verify_vote(&tampered).unwrap());
        let mut tampered = vote.clone();
        tampered.message.height = 43;
        assert!(!verify_vote(&tampered).unwrap());
        let mut tampered = vote.clone();
        tampered.message.chain_id = "laza-2".to_string();
        assert!(!verify_vote(&tampered).unwrap());
    }

    #[test]
    fn generic_trait_sign_verify() {
        let kp = LazaKeyPair::generate_random(CurveType::FnDsa512).unwrap();
        let sig = sign_consensus_message(kp.signing_key(), &msg()).unwrap();
        assert!(verify_consensus_message(kp.verifying_key(), &msg(), &sig).unwrap());
        assert!(
            verify_vote_with_keypair(
                &kp,
                &SignedVote {
                    voter_id: kp.wallet_keypair().tagged_address(),
                    curve: CurveType::FnDsa512,
                    message: msg(),
                    signature: {
                        let s2 = kp.signing_key().sign(&msg().encode()).unwrap();
                        s2.into_bytes()
                    },
                }
            )
            .unwrap()
        );
    }

    #[test]
    fn batch_mixed_curves() {
        let m = msg();
        let mut votes = Vec::new();
        for curve in [CurveType::Dilithium3, CurveType::FnDsa512, CurveType::K256Dilithium3] {
            let key = ValidatorKey::generate(curve).unwrap();
            votes.push(sign_vote(&key, &m).unwrap());
        }
        assert!(verify_vote_batch(&votes).unwrap());

        let mut bad = votes.clone();
        bad[1].signature = vec![0u8; 32];
        assert!(!verify_vote_batch(&bad).unwrap());
        assert!(verify_vote_batch(&[]).is_err());
    }
}
