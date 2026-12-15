// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Equivocation (double-signing) evidence.
//!
//! A validator equivocates when it signs two different consensus
//! messages for the same `(chain_id, height, round)` from the same
//! voter key. The pair of conflicting SignedVotes is self-contained
//! slashing evidence: anyone can verify both signatures offline.

use std::collections::HashMap;

use super::error::ConsensusError;
use super::vote::{SignedVote, verify_vote};

/// Proof of equivocation: two conflicting votes by one voter at the
/// same height/round.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EquivocationEvidence {
    /// The equivocating voter (tagged address).
    pub voter_id: String,
    /// First conflicting vote.
    pub vote_a: SignedVote,
    /// Second conflicting vote.
    pub vote_b: SignedVote,
}

/// Check two votes for equivocation: same voter, chain, height and
/// round, but different vote content (kind or payload hash).
/// Returns the evidence when both signatures verify and conflict.
pub fn detect_equivocation(
    a: &SignedVote,
    b: &SignedVote,
) -> Result<Option<EquivocationEvidence>, ConsensusError> {
    let same_slot = a.voter_id == b.voter_id
        && a.message.chain_id == b.message.chain_id
        && a.message.height == b.message.height
        && a.message.round == b.message.round;
    let conflict =
        a.message.kind != b.message.kind || a.message.payload_hash != b.message.payload_hash;
    if !same_slot || !conflict {
        return Ok(None);
    }
    if !verify_vote(a)? || !verify_vote(b)? {
        return Err(ConsensusError::InvalidInput(
            "equivocation candidate has invalid signature".to_string(),
        ));
    }
    Ok(Some(EquivocationEvidence {
        voter_id: a.voter_id.clone(),
        vote_a: a.clone(),
        vote_b: b.clone(),
    }))
}

/// Find all equivocation evidence in a vote set (grouped by
/// voter/chain/height/round; pairs with conflicting content).
/// Each vote is signature-verified exactly once up front; invalid
/// votes are excluded (they cannot form evidence), so an untrusted
/// vote set costs one verification per vote, not one per pair.
pub fn find_equivocations(
    votes: &[SignedVote],
) -> Result<Vec<EquivocationEvidence>, ConsensusError> {
    let mut valid: Vec<&SignedVote> = Vec::with_capacity(votes.len());
    for vote in votes {
        // Ok(false) and Err both mean "not a valid vote": it cannot
        // form evidence, and must not abort the whole scan.
        if matches!(verify_vote(vote), Ok(true)) {
            valid.push(vote);
        }
    }

    let mut groups: HashMap<(String, String, u64, u64), Vec<&SignedVote>> = HashMap::new();
    for vote in valid {
        groups
            .entry((
                vote.voter_id.clone(),
                vote.message.chain_id.clone(),
                vote.message.height,
                vote.message.round,
            ))
            .or_default()
            .push(vote);
    }

    let mut evidence = Vec::new();
    for group in groups.values() {
        for i in 0..group.len() {
            for j in (i + 1)..group.len() {
                // Both votes already verified above; conflict is a
                // pure content comparison within the slot.
                let (a, b) = (group[i], group[j]);
                if a.message.kind != b.message.kind
                    || a.message.payload_hash != b.message.payload_hash
                {
                    evidence.push(EquivocationEvidence {
                        voter_id: a.voter_id.clone(),
                        vote_a: a.clone(),
                        vote_b: b.clone(),
                    });
                }
            }
        }
    }
    Ok(evidence)
}

/// Verify equivocation evidence standalone (both votes valid and conflicting).
pub fn verify_equivocation(evidence: &EquivocationEvidence) -> Result<bool, ConsensusError> {
    Ok(detect_equivocation(&evidence.vote_a, &evidence.vote_b)?.is_some()
        && evidence.vote_a.voter_id == evidence.voter_id
        && evidence.vote_b.voter_id == evidence.voter_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use laza_crypto::keys::CurveType;

    use crate::keys::ValidatorKey;
    use crate::message::{ConsensusMessage, VoteKind};
    use crate::vote::sign_vote;

    fn key() -> ValidatorKey {
        ValidatorKey::generate(CurveType::Dilithium3).unwrap()
    }

    fn msg(payload: u8, round: u64) -> ConsensusMessage {
        ConsensusMessage {
            chain_id: "laza-1".to_string(),
            kind: VoteKind::Precommit,
            height: 42,
            round,
            payload_hash: [payload; 32],
        }
    }

    #[test]
    fn equivocation_detected_and_verified() {
        let k = key();
        let a = sign_vote(&k, &msg(1, 0)).unwrap();
        let b = sign_vote(&k, &msg(2, 0)).unwrap();
        let ev = detect_equivocation(&a, &b).unwrap().expect("must equivocate");
        assert!(verify_equivocation(&ev).unwrap());

        // Same content re-signed (deterministic schemes may coincide),
        // different round, or different voter are not equivocation.
        assert!(detect_equivocation(&a, &a).unwrap().is_none());
        let other_round = sign_vote(&k, &msg(2, 1)).unwrap();
        assert!(detect_equivocation(&a, &other_round).unwrap().is_none());
        let other = sign_vote(&key(), &msg(2, 0)).unwrap();
        assert!(detect_equivocation(&a, &other).unwrap().is_none());
    }

    #[test]
    fn find_equivocations_groups_by_slot() {
        let k = key();
        let votes = vec![
            sign_vote(&k, &msg(1, 0)).unwrap(),
            sign_vote(&k, &msg(2, 0)).unwrap(),
            sign_vote(&k, &msg(1, 1)).unwrap(),
        ];
        let found = find_equivocations(&votes).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].voter_id, k.voter_id());
    }

    #[test]
    fn invalid_votes_do_not_form_evidence() {
        let k = key();
        let a = sign_vote(&k, &msg(1, 0)).unwrap();
        let mut bad = sign_vote(&k, &msg(2, 0)).unwrap();
        bad.signature = vec![0u8; bad.signature.len()];
        assert!(find_equivocations(&[a, bad]).unwrap().is_empty());
    }
}
