// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum consensus signing: validator keys, domain-separated
//! votes, batch verification, equivocation evidence, and a validator
//! registry.
//!
//! # Model
//!
//! A validator is identified by its **tagged address**
//! (`Curve:public-key`, see [`ValidatorKey::voter_id`]). Signing and
//! verification operate on the canonical encoding of a
//! [`ConsensusMessage`] (chain id, vote kind, height, round, payload
//! hash — see the `message` module), so a signature is bound to one
//! chain/height/round/payload and cannot be replayed elsewhere. The
//! same `laza_crypto` `SigningKey`/`VerifyingKey` traits work here
//! directly, so HSM/KMS-backed validators plug in
//! without changes to verification logic ([`sign_consensus_message`],
//! [`verify_consensus_message`]).
//!
//! # Curve guidance
//!
//! Prefer pure post-quantum curves for new validator sets
//! ([`PQ_CONSENSUS_CURVES`]: ML-DSA-65 `Dilithium3` is the balanced
//! default; Falcon-512 has the smallest signatures and fastest
//! verification). Hybrid curves ([`HYBRID_CONSENSUS_CURVES`]) ease
//! transition from classical validator keys. SPHINCS+ is suitable
//! only where its slow signing and ~49 KiB signatures are acceptable
//! (e.g. cold/backup validators), not the hot consensus path.
//! ML-KEM keys encapsulate and cannot sign; ZkLogin is a session
//! identity, not a validator key.
//!
//! # Example
//!
//! ```
//! use lazacrypto_consensus::{
//!     ConsensusMessage, ValidatorKey, ValidatorRegistry, VoteKind, sign_vote,
//! };
//! use laza_crypto::CurveType;
//!
//! let key = ValidatorKey::generate(CurveType::Dilithium3).unwrap();
//! let msg = ConsensusMessage {
//!     chain_id: "laza-1".to_string(),
//!     kind: VoteKind::Precommit,
//!     height: 42,
//!     round: 0,
//!     payload_hash: [7u8; 32],
//! };
//! let vote = sign_vote(&key, &msg).unwrap();
//!
//! let mut registry = ValidatorRegistry::new();
//! registry.register(&key, 42, Some("validator-1".to_string())).unwrap();
//! assert!(registry.verify_vote(&vote).unwrap());
//! ```

#![deny(unsafe_code)]

pub mod error;
pub mod evidence;
pub mod keys;
pub mod message;
pub mod registry;
pub mod vote;

pub use error::ConsensusError;
pub use evidence::{
    EquivocationEvidence, detect_equivocation, find_equivocations, verify_equivocation,
};
pub use keys::{
    HYBRID_CONSENSUS_CURVES, PQ_CONSENSUS_CURVES, ValidatorKey, is_consensus_suitable_curve,
};
pub use message::{CONSENSUS_DOMAIN, ConsensusMessage, VoteKind};
pub use registry::{ValidatorEntry, ValidatorRegistry, ValidatorStatus};
pub use vote::{
    SignedVote, sign_consensus_message, sign_vote, verify_consensus_message, verify_vote,
    verify_vote_batch, verify_vote_with_keypair,
};
