// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Validator keys for consensus signing.
//!
//! A [`ValidatorKey`] wraps [`LazaKeyPair`] restricted to curves that
//! can actually sign consensus messages. Post-quantum curves
//! (ML-DSA/Falcon/SLH-DSA) and classical+PQC hybrids are the intended
//! choices; classical-only curves work but offer no quantum
//! resistance.

use laza_crypto::keys::CurveType;
use laza_crypto::signatures::{CryptoKeyPair, LazaKeyPair};

use super::error::ConsensusError;

/// Curves suitable for consensus signing (everything that can sign;
/// ML-KEM keys encapsulate and ZkLogin has no key material).
#[must_use]
pub fn is_consensus_suitable_curve(curve: CurveType) -> bool {
    !matches!(
        curve,
        CurveType::MlKem512 | CurveType::MlKem768 | CurveType::MlKem1024 | CurveType::ZkLogin
    )
}

/// Post-quantum consensus curves (pure PQC, no classical component).
pub const PQ_CONSENSUS_CURVES: &[CurveType] = &[
    CurveType::Dilithium2,
    CurveType::Dilithium3,
    CurveType::Dilithium5,
    CurveType::FnDsa512,
    CurveType::FnDsa1024,
    CurveType::SphincsPlusSha256Robust,
];

/// Hybrid classical+PQC consensus curves.
pub const HYBRID_CONSENSUS_CURVES: &[CurveType] =
    &[CurveType::Ed25519Dilithium3, CurveType::K256Dilithium3];

/// A validator signing key.
#[derive(Debug)]
pub struct ValidatorKey {
    inner: LazaKeyPair,
}

impl ValidatorKey {
    /// Generate a fresh validator key for `curve` from OS randomness.
    pub fn generate(curve: CurveType) -> Result<Self, ConsensusError> {
        if !is_consensus_suitable_curve(curve) {
            return Err(ConsensusError::UnsupportedCurve(curve));
        }
        Ok(Self { inner: LazaKeyPair::generate_random(curve)? })
    }

    /// Deterministic validator key from seed material (64+ bytes;
    /// see `CryptoKeyPair::from_seed` derivation rules).
    pub fn from_seed(seed: &[u8], curve: CurveType) -> Result<Self, ConsensusError> {
        if !is_consensus_suitable_curve(curve) {
            return Err(ConsensusError::UnsupportedCurve(curve));
        }
        Ok(Self { inner: LazaKeyPair::from_seed(seed, curve)? })
    }

    /// Derive a validator key from a BIP39 mnemonic phrase.
    pub fn from_mnemonic(phrase: &str, curve: CurveType) -> Result<Self, ConsensusError> {
        if !is_consensus_suitable_curve(curve) {
            return Err(ConsensusError::UnsupportedCurve(curve));
        }
        Ok(Self { inner: LazaKeyPair::from_mnemonic(phrase, curve)? })
    }

    /// Import a validator key from a (possibly prefixed) private key.
    pub fn from_private_key(private_key: &str, curve: CurveType) -> Result<Self, ConsensusError> {
        if !is_consensus_suitable_curve(curve) {
            return Err(ConsensusError::UnsupportedCurve(curve));
        }
        Ok(Self { inner: LazaKeyPair::from_private_key(private_key, curve)? })
    }

    /// The curve/algorithm of this validator key.
    #[must_use]
    pub fn curve_type(&self) -> CurveType {
        self.inner.curve_type()
    }

    /// Voter identity: the tagged address (`Curve:public-key`).
    #[must_use]
    pub fn voter_id(&self) -> String {
        self.inner.wallet_keypair().tagged_address()
    }

    /// Bare public key (hex; `classical:pqc` combined hex for hybrids).
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.inner.wallet_keypair().public_key
    }

    /// The underlying trait keypair (signing/verifying halves).
    #[must_use]
    pub fn keypair(&self) -> &LazaKeyPair {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_rejects_unsuitable_curves() {
        for curve in [CurveType::Dilithium3, CurveType::FnDsa512, CurveType::K256Dilithium3] {
            let vk = ValidatorKey::generate(curve).unwrap();
            assert_eq!(vk.curve_type(), curve);
            assert!(vk.voter_id().starts_with(&format!("{curve}:")));
        }
        for curve in [CurveType::MlKem768, CurveType::ZkLogin] {
            assert!(matches!(
                ValidatorKey::generate(curve),
                Err(ConsensusError::UnsupportedCurve(c)) if c == curve
            ));
        }
    }

    #[test]
    fn from_seed_is_deterministic() {
        let a = ValidatorKey::from_seed(&[9u8; 64], CurveType::Dilithium3).unwrap();
        let b = ValidatorKey::from_seed(&[9u8; 64], CurveType::Dilithium3).unwrap();
        assert_eq!(a.voter_id(), b.voter_id());
    }
}
