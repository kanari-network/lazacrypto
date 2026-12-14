// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! secp256k1-native helpers that are not part of the wallet sign/verify pair.
//!
//! These back the K1 Move natives (`ecrecover`, `decompress_pubkey` and the
//! BIP-340 Schnorr branch of `verify`). They live outside `k256.rs` so that
//! module stays focused on `sign_message_k256` / `verify_signature_k256`.

use k256::{
    PublicKey as K256PublicKey,
    ecdsa::{
        RecoveryId as K256RecoveryId, Signature as K256EcdsaSignature,
        VerifyingKey as K256VerifyingKey,
    },
    elliptic_curve::sec1::ToSec1Point,
    schnorr::{Signature as K256SchnorrSignature, VerifyingKey as K256SchnorrVerifyingKey},
};

/// Errors from the classical secp256k1 native helpers, mapped to Move error
/// codes `1/2/3/5/6/7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicalVerificationError {
    InvalidRecovery,
    InvalidSignature,
    InvalidPublicKey,
    InvalidXOnlyPublicKey,
    InvalidMessage,
    InvalidSchnorrSignature,
}

/// Lightweight SEC1 key-shape check before delegating to the ECDSA verifier.
///
/// The 32-byte x-only shape is accepted here only so the K1 native can route
/// it to the BIP-340 Schnorr branch; `verify_signature_k256`/`_p256` reject
/// x-only keys themselves to avoid two public keys sharing one identity.
#[must_use]
pub fn has_valid_sec1_pubkey_shape(public_key: &[u8]) -> bool {
    match public_key.len() {
        32 | 64 => true,
        33 => matches!(public_key[0], 0x02 | 0x03),
        65 => public_key[0] == 0x04,
        _ => false,
    }
}

/// Recover the compressed (33-byte) secp256k1 public key from a 65-byte
/// `r || s || v` signature over a 32-byte digest.
///
/// `v` accepts `0..=3` (and the legacy `27`/`28` Ethereum spellings).
/// Implemented with `k256` (pure Rust) — works on every target incl. wasm.
pub fn recover_secp256k1_public_key(
    signature: &[u8],
    msg_hash: &[u8],
) -> Result<Vec<u8>, ClassicalVerificationError> {
    if signature.len() != 65 {
        return Err(ClassicalVerificationError::InvalidSignature);
    }
    if msg_hash.len() != 32 {
        return Err(ClassicalVerificationError::InvalidMessage);
    }

    let v = signature[64];
    let recovery_byte = if v <= 3 {
        v
    } else if v == 27 || v == 28 {
        v - 27
    } else {
        return Err(ClassicalVerificationError::InvalidRecovery);
    };
    let recovery_id = K256RecoveryId::try_from(recovery_byte)
        .map_err(|_| ClassicalVerificationError::InvalidRecovery)?;
    let sig = K256EcdsaSignature::from_slice(&signature[..64])
        .map_err(|_| ClassicalVerificationError::InvalidRecovery)?;

    let recovered = K256VerifyingKey::recover_from_prehash(msg_hash, &sig, recovery_id)
        .map_err(|_| ClassicalVerificationError::InvalidRecovery)?;
    Ok(recovered.to_sec1_point(true).as_bytes().to_vec())
}

/// Decompress a SEC1 public key into its 65-byte `0x04 || X || Y` form.
pub fn decompress_secp256k1_pubkey(
    public_key: &[u8],
) -> Result<Vec<u8>, ClassicalVerificationError> {
    let normalized = if public_key.len() == 64 {
        let mut prefixed = Vec::with_capacity(65);
        prefixed.push(0x04);
        prefixed.extend_from_slice(public_key);
        prefixed
    } else {
        public_key.to_vec()
    };
    let public_key = K256PublicKey::from_sec1_bytes(&normalized)
        .map_err(|_| ClassicalVerificationError::InvalidPublicKey)?;
    Ok(public_key.to_sec1_point(false).as_bytes().to_vec())
}

/// Verify a BIP-340 Schnorr signature with a 32-byte x-only public key.
/// Implemented with `k256::schnorr` (pure Rust) — works on every target incl. wasm.
pub fn verify_schnorr_secp256k1(
    public_key: &[u8],
    signature: &[u8],
    msg: &[u8],
) -> Result<bool, ClassicalVerificationError> {
    let msg32: [u8; 32] = msg.try_into().map_err(|_| ClassicalVerificationError::InvalidMessage)?;
    let verifying_key = K256SchnorrVerifyingKey::from_slice(public_key)
        .map_err(|_| ClassicalVerificationError::InvalidXOnlyPublicKey)?;
    let signature = K256SchnorrSignature::from_slice(signature)
        .map_err(|_| ClassicalVerificationError::InvalidSchnorrSignature)?;
    Ok(verifying_key.verify_raw(&msg32, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey as K256EcdsaSigningKey;
    use k256::schnorr::SigningKey as K256SchnorrSigningKey;
    use sha3::{Digest, Sha3_256};

    #[test]
    fn recover_roundtrip_and_legacy_v() {
        let sk = K256EcdsaSigningKey::from_slice(&[7u8; 32]).unwrap();
        let digest = Sha3_256::digest(b"hello");
        let (sig, recid) = sk.sign_prehash_recoverable(&digest);
        let expected = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();

        let mut sig65 = sig.to_bytes().as_slice().to_vec();
        sig65.push(u8::from(recid));
        assert_eq!(recover_secp256k1_public_key(&sig65, &digest).unwrap(), expected);

        // Legacy Ethereum v spelling (27/28).
        let mut legacy = sig.to_bytes().as_slice().to_vec();
        legacy.push(27 + u8::from(recid));
        assert_eq!(recover_secp256k1_public_key(&legacy, &digest).unwrap(), expected);

        // Wrong digest recovers a different key (or errors) — never the expected one.
        if let Ok(wrong) = recover_secp256k1_public_key(&sig65, &Sha3_256::digest(b"other")) {
            assert_ne!(wrong, expected);
        }

        // Malformed inputs error, never panic.
        assert!(recover_secp256k1_public_key(&sig65[..64], &digest).is_err());
        assert!(recover_secp256k1_public_key(&sig65, &digest[..31]).is_err());
        let mut bad_v = sig65.clone();
        *bad_v.last_mut().unwrap() = 99;
        assert!(recover_secp256k1_public_key(&bad_v, &digest).is_err());
    }

    #[test]
    fn schnorr_verify_roundtrip() {
        let sk = K256SchnorrSigningKey::from_slice(&[7u8; 32]).unwrap();
        let msg = Sha3_256::digest(b"hello");
        let sig = sk.sign_raw(&msg, &[0u8; 32]).unwrap();
        let vk = sk.verifying_key();
        assert!(verify_schnorr_secp256k1(&vk.to_bytes(), &sig.to_bytes(), &msg).unwrap());
        assert!(
            !verify_schnorr_secp256k1(&vk.to_bytes(), &sig.to_bytes(), &Sha3_256::digest(b"other"))
                .unwrap()
        );
        assert!(verify_schnorr_secp256k1(&[0u8; 31], &sig.to_bytes(), &msg).is_err());
        assert!(verify_schnorr_secp256k1(&vk.to_bytes(), &sig.to_bytes(), &msg[..31]).is_err());
    }
}
