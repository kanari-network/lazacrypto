// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

use sha3::{Digest, Sha3_256};

use p521::{
    SecretKey as P521SecretKey,
    ecdsa::{
        Signature as P521Signature, SigningKey, VerifyingKey,
        signature::hazmat::{PrehashSigner, PrehashVerifier},
    },
};

use zeroize::Zeroize;

use crate::SignatureError;

// SEC1 shapes for P-521 (66-byte field elements).
const P521_UNCOMPRESSED_LEN: usize = 133;
const P521_COMPRESSED_LEN: usize = 67;
const P521_RAW_XY_LEN: usize = 132;
const P521_X_ONLY_LEN: usize = 66;

/// Verify a signature using P521 (secp521r1).
///
/// **⚠️ Laza P521 signs the SHA3-256 prehash directly** (same scheme
/// as K256/P256/P384, for domain separation across curves):
/// - `prehash = SHA3-256(message)`
/// - `verify_prehash(prehash, signature)` — no second SHA-512 digest
/// - DER, low-S only
pub fn verify_signature_p521(
    address_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SignatureError> {
    // Parse the signature. Re-encoding must reproduce the exact input: this
    // rejects non-minimal length/INTEGER encodings as well as trailing bytes.
    let raw_signature = signature;
    let signature = P521Signature::from_der(raw_signature)
        .map_err(|_| SignatureError::InvalidFormat("Invalid signature format".to_string()))?;
    if signature.to_der().as_bytes() != raw_signature {
        return Err(SignatureError::InvalidFormat("Non-canonical DER encoding".to_string()));
    }

    if bool::from(p521::elliptic_curve::scalar::IsHigh::is_high(&signature.s())) {
        return Err(SignatureError::InvalidFormat(
            "High S value - malleable signature".to_string(),
        ));
    }

    // ⚠️ LAZA-SPECIFIC: SHA3-256 prehash, signed/verified directly via the
    // ECDSA prehash API (no extra SHA-512 digest).
    let message_hash = Sha3_256::digest(message);

    // Normalize and decode the address hex (may be raw sec1 bytes or X/Y without prefix)
    let raw_key = crate::keys::extract_raw_key(address_hex);
    let decoded_hex = match hex::decode(raw_key) {
        Ok(v) => v,
        Err(_) => {
            return Err(SignatureError::InvalidPublicKey("Invalid address format".to_string()));
        }
    };

    // Accept these input shapes:
    // - 133 bytes: full SEC1 (0x04 || X || Y)
    // - 67 bytes: compressed SEC1 (0x02/0x03 || X)
    // - 132 bytes: raw X||Y (add 0x04)
    //
    // x-only (66-byte) keys are ambiguous (two possible Y parities), so ECDSA
    // rejects them instead of trying both.
    if decoded_hex.len() == P521_X_ONLY_LEN {
        return Err(SignatureError::InvalidPublicKey(
            "x-only ECDSA keys are ambiguous; use SEC1".to_string(),
        ));
    }
    if decoded_hex.len() == P521_UNCOMPRESSED_LEN
        && let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&decoded_hex)
        && verifying_key.verify_prehash(&message_hash, &signature).is_ok()
    {
        return Ok(true);
    }

    // Try compressed SEC1 if present (67 bytes)
    if decoded_hex.len() == P521_COMPRESSED_LEN {
        if decoded_hex[0] == 0x02 || decoded_hex[0] == 0x03 {
            if let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&decoded_hex)
                && verifying_key.verify_prehash(&message_hash, &signature).is_ok()
            {
                return Ok(true);
            }
        } else {
            return Err(SignatureError::InvalidPublicKey("Invalid address format".to_string()));
        }
    }

    // Try raw uncompressed (X||Y) of 132 bytes by adding 0x04 prefix
    if decoded_hex.len() == P521_RAW_XY_LEN {
        let mut public_key_bytes = Vec::with_capacity(P521_UNCOMPRESSED_LEN);
        public_key_bytes.push(0x04);
        public_key_bytes.extend_from_slice(&decoded_hex);
        if let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&public_key_bytes)
            && verifying_key.verify_prehash(&message_hash, &signature).is_ok()
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Sign a message using P521 (secp521r1) private key.
///
/// **⚠️ IMPORTANT: Laza-Specific Pre-Hashing (Same as K256/P256/P384)**
///
/// This function automatically hashes the message with SHA3-256 BEFORE signing.
/// - Input: Raw message bytes
/// - Internal: `message_hash = SHA3-256(message)`
/// - Operation: Sign the hash, not the raw message
///
/// **CRITICAL - DO NOT DOUBLE-HASH:**
/// ✅ Correct: `sign_message(key, message, P521)`
/// ❌ Wrong:   `sign_message(key, sha256(message), P521)`
pub fn sign_message_p521(private_key_hex: &str, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
    // ⚠️ LAZA-SPECIFIC: SHA3-256 prehash signed directly, same as K256/P256/P384.
    let message_hash = Sha3_256::digest(message);

    // Convert hex private key to bytes with zeroization
    let mut private_key_bytes = hex::decode(private_key_hex)
        .map_err(|_| SignatureError::InvalidPrivateKey("Invalid private key".to_string()))?;

    // Create signing key from private key
    let secret_key = P521SecretKey::from_slice(&private_key_bytes)
        .map_err(|_| SignatureError::InvalidPrivateKey("Invalid private key".to_string()))?;
    let signing_key = SigningKey::from(secret_key);

    // Zeroize private key bytes immediately after use
    private_key_bytes.zeroize();

    // Sign the SHA3 prehash directly and enforce low-S.
    let mut signature: P521Signature = signing_key
        .sign_prehash(&message_hash)
        .map_err(|_| SignatureError::InvalidPrivateKey("Failed to sign prehash".to_string()))?;
    if bool::from(p521::elliptic_curve::scalar::IsHigh::is_high(&signature.s())) {
        let r_bytes = signature.r().to_bytes();
        let s_low = (-signature.s()).to_bytes();
        signature = P521Signature::from_scalars(r_bytes, s_low)
            .map_err(|_| SignatureError::InvalidFormat("Failed to normalize S".to_string()))?;
    }

    // Convert DER signature to bytes correctly
    let der_bytes = signature.to_der();
    Ok(der_bytes.as_bytes().to_vec())
}
