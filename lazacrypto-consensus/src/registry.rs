// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Validator registry: who may sign consensus messages, and who was
//! revoked. The registry stores only public identity data (tagged
//! public keys); private keys never enter it.

use std::collections::HashMap;

use laza_crypto::keys::{CurveType, KeyPair};

use super::error::ConsensusError;
use super::keys::{ValidatorKey, is_consensus_suitable_curve};
use super::vote::{SignedVote, verify_vote};

/// Lifecycle status of a registered validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ValidatorStatus {
    /// May sign and vote.
    Active,
    /// Removed at the given height; votes stop counting.
    Revoked {
        /// Height at which the revocation took effect.
        at_height: u64,
    },
}

/// One registry entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ValidatorEntry {
    /// Curve of the validator key.
    pub curve: CurveType,
    /// Bare public key (hex; `classical:pqc` combined hex for hybrids).
    pub public_key: String,
    /// Optional human-readable label.
    pub label: Option<String>,
    /// Height at which the validator was registered.
    pub registered_at_height: u64,
    /// Current lifecycle status.
    pub status: ValidatorStatus,
}

impl ValidatorEntry {
    /// Tagged voter id for this entry.
    #[must_use]
    pub fn voter_id(&self) -> String {
        format!("{}:{}", self.curve, self.public_key)
    }

    /// Whether the validator may currently sign/vote.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == ValidatorStatus::Active
    }
}

/// Registry of consensus validators keyed by tagged voter id.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ValidatorRegistry {
    entries: HashMap<String, ValidatorEntry>,
}

impl ValidatorRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self { entries: HashMap::new() }
    }

    /// Number of registered validators (active + revoked).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the registry has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Register a validator key (Active from `at_height`).
    pub fn register(
        &mut self,
        key: &ValidatorKey,
        at_height: u64,
        label: Option<String>,
    ) -> Result<(), ConsensusError> {
        self.register_public(key.curve_type(), key.public_key(), at_height, label)
    }

    /// Register by bare public key. Rejects duplicate registration and
    /// curves that cannot sign (KEM/session curves).
    pub fn register_public(
        &mut self,
        curve: CurveType,
        public_key: &str,
        at_height: u64,
        label: Option<String>,
    ) -> Result<(), ConsensusError> {
        if !is_consensus_suitable_curve(curve) {
            return Err(ConsensusError::UnsupportedCurve(curve));
        }
        if public_key.trim().is_empty() {
            return Err(ConsensusError::InvalidInput("empty public key".to_string()));
        }
        // Fail fast on malformed registrations and canonicalize the
        // encoding: trim, then lowercase-hex each `:`-separated
        // component (hybrids are `classical:pqc`). The same key bytes
        // must always resolve to one voter identity regardless of the
        // caller's hex case or surrounding whitespace — otherwise a
        // case variant would register as a second, distinct voter.
        // (Component lengths per curve are enforced at verify time.)
        let mut parts = Vec::new();
        for part in public_key.trim().split(':') {
            if part.is_empty() {
                return Err(ConsensusError::InvalidInput("public key must be hex".to_string()));
            }
            let bytes = hex::decode(part)
                .map_err(|_| ConsensusError::InvalidInput("public key must be hex".to_string()))?;
            parts.push(hex::encode(bytes));
        }
        let entry = ValidatorEntry {
            curve,
            public_key: parts.join(":"),
            label,
            registered_at_height: at_height,
            status: ValidatorStatus::Active,
        };
        let id = entry.voter_id();
        if self.entries.contains_key(&id) {
            return Err(ConsensusError::AlreadyRegistered(id));
        }
        self.entries.insert(id, entry);
        Ok(())
    }

    /// Revoke a validator at `at_height` (votes stop counting from here).
    pub fn revoke(&mut self, voter_id: &str, at_height: u64) -> Result<(), ConsensusError> {
        let entry = self
            .entries
            .get_mut(voter_id)
            .ok_or_else(|| ConsensusError::UnknownValidator(voter_id.to_string()))?;
        if entry.status != ValidatorStatus::Active {
            return Err(ConsensusError::AlreadyRevoked(voter_id.to_string()));
        }
        entry.status = ValidatorStatus::Revoked { at_height };
        Ok(())
    }

    /// Look up an entry by voter id.
    #[must_use]
    pub fn get(&self, voter_id: &str) -> Option<&ValidatorEntry> {
        self.entries.get(voter_id)
    }

    /// Whether `voter_id` is registered and active.
    #[must_use]
    pub fn is_active(&self, voter_id: &str) -> bool {
        self.entries.get(voter_id).map(|e| e.is_active()).unwrap_or(false)
    }

    /// All entries (any status).
    pub fn entries(&self) -> impl Iterator<Item = (&String, &ValidatorEntry)> {
        self.entries.iter()
    }

    /// Active validators only.
    pub fn active_voters(&self) -> impl Iterator<Item = (&String, &ValidatorEntry)> {
        self.entries.iter().filter(|(_, e)| e.is_active())
    }

    /// Verify a vote against this registry: voter must be registered,
    /// active, and the signature must verify. Unknown/revoked voters
    /// are errors (fail-closed), a bad signature is `Ok(false)`.
    pub fn verify_vote(&self, vote: &SignedVote) -> Result<bool, ConsensusError> {
        let entry = self
            .entries
            .get(&vote.voter_id)
            .ok_or_else(|| ConsensusError::UnknownValidator(vote.voter_id.clone()))?;
        if entry.curve != vote.curve {
            return Err(ConsensusError::InvalidInput("voter curve mismatch".to_string()));
        }
        if !entry.is_active() {
            return Err(ConsensusError::RevokedValidator(vote.voter_id.clone()));
        }
        // Cross-check the registry copy matches the vote's claimed key
        // (tagged id already embeds it, but keep the invariant explicit).
        let (curve, public_part) = KeyPair::parse_tagged_address(&vote.voter_id)
            .ok_or_else(|| ConsensusError::InvalidInput("voter id is not tagged".to_string()))?;
        if curve != entry.curve || public_part != entry.public_key {
            return Err(ConsensusError::InvalidInput("voter key mismatch".to_string()));
        }
        verify_vote(vote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{ConsensusMessage, VoteKind};
    use crate::vote::sign_vote;

    fn msg() -> ConsensusMessage {
        ConsensusMessage {
            chain_id: "laza-1".to_string(),
            kind: VoteKind::Precommit,
            height: 10,
            round: 0,
            payload_hash: [3u8; 32],
        }
    }

    #[test]
    fn register_revoke_and_verify_flow() {
        let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
        let vote = sign_vote(&key, &msg()).unwrap();
        let mut reg = ValidatorRegistry::new();

        // Unknown before registration.
        assert!(matches!(reg.verify_vote(&vote), Err(ConsensusError::UnknownValidator(_))));

        reg.register(&key, 10, Some("validator-1".to_string())).unwrap();
        assert!(reg.is_active(&key.voter_id()));
        assert!(reg.verify_vote(&vote).unwrap());

        // Duplicate registration and revocation edge cases.
        assert!(reg.register(&key, 11, None).is_err());
        reg.revoke(&key.voter_id(), 12).unwrap();
        assert!(!reg.is_active(&key.voter_id()));
        assert!(matches!(reg.verify_vote(&vote), Err(ConsensusError::RevokedValidator(_))));
        assert!(reg.revoke(&key.voter_id(), 13).is_err());
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.active_voters().count(), 0);
    }

    #[test]
    fn register_rejects_unsuitable_curves_and_empty_keys() {
        let mut reg = ValidatorRegistry::new();
        assert!(matches!(
            reg.register_public(CurveType::MlKem768, "abcd", 0, None),
            Err(ConsensusError::UnsupportedCurve(CurveType::MlKem768))
        ));
        assert!(reg.register_public(CurveType::Dilithium3, "  ", 0, None).is_err());
        assert!(reg.is_empty());
    }
}
