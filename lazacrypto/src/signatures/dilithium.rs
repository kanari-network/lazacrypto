// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA (Dilithium) sign/verify entry points for all three FIPS 204
//! parameter sets. The per-set `dilithium{2,3,5}` modules previously
//! duplicated this logic verbatim; it now lives here once, over the
//! shared `ml_dsa_provider` primitives. (Legacy per-set module paths
//! are kept as re-export shims in `signatures::mod`.)

use zeroize::Zeroizing;

use crate::{SignatureError, signatures::ml_dsa_provider};

type VerifyFn = fn(&[u8], &[u8], &[u8]) -> Result<bool, SignatureError>;
type SignFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, SignatureError>;

fn verify_mldsa(
    address_hex: &str,
    message: &[u8],
    signature: &[u8],
    label: &str,
    pub_len: usize,
    sig_len: usize,
    verify: VerifyFn,
) -> Result<bool, SignatureError> {
    let pqc_pub_raw = crate::keys::extract_raw_key(address_hex);
    let pub_bytes = hex::decode(pqc_pub_raw)
        .map_err(|_| SignatureError::InvalidPublicKey("Invalid public key hex".to_string()))?;
    if pub_bytes.len() != pub_len {
        return Err(SignatureError::InvalidPublicKey(format!("Invalid {label} public key")));
    }
    if signature.len() != sig_len {
        return Err(SignatureError::InvalidFormat(format!("Invalid {label} signature length")));
    }
    verify(&pub_bytes, message, signature)
}

fn sign_mldsa(
    private_key_hex: &str,
    message: &[u8],
    sign: SignFn,
) -> Result<Vec<u8>, SignatureError> {
    let raw = crate::keys::extract_raw_key(private_key_hex);
    let secret_hex = raw.split_once(':').map(|(secret, _)| secret).unwrap_or(raw);
    let sk_bytes: Zeroizing<Vec<u8>> =
        Zeroizing::new(hex::decode(secret_hex).map_err(|_| {
            SignatureError::InvalidPrivateKey("Invalid private key hex".to_string())
        })?);
    sign(&sk_bytes, message)
}

/// Verify a signature using Dilithium2-compatible ML-DSA-44 (FIPS 204).
pub fn verify_signature_dilithium2(
    address_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SignatureError> {
    verify_mldsa(
        address_hex,
        message,
        signature,
        "ML-DSA-44",
        ml_dsa_provider::ML_DSA_44_PUBLIC_KEY_BYTES,
        ml_dsa_provider::ML_DSA_44_SIGNATURE_BYTES,
        ml_dsa_provider::verify_mldsa44,
    )
}

/// Sign a message using an ML-DSA-44 seed private key.
pub fn sign_message_dilithium2(
    private_key_hex: &str,
    message: &[u8],
) -> Result<Vec<u8>, SignatureError> {
    sign_mldsa(private_key_hex, message, ml_dsa_provider::sign_mldsa44)
}

/// Verify a signature using Dilithium3-compatible ML-DSA-65 (FIPS 204).
pub fn verify_signature_dilithium3(
    address_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SignatureError> {
    verify_mldsa(
        address_hex,
        message,
        signature,
        "ML-DSA-65",
        ml_dsa_provider::ML_DSA_65_PUBLIC_KEY_BYTES,
        ml_dsa_provider::ML_DSA_65_SIGNATURE_BYTES,
        ml_dsa_provider::verify_mldsa65,
    )
}

/// Sign a message using an ML-DSA-65 seed private key.
pub fn sign_message_dilithium3(
    private_key_hex: &str,
    message: &[u8],
) -> Result<Vec<u8>, SignatureError> {
    sign_mldsa(private_key_hex, message, ml_dsa_provider::sign_mldsa65)
}

/// Verify a signature using Dilithium5-compatible ML-DSA-87 (FIPS 204).
pub fn verify_signature_dilithium5(
    address_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SignatureError> {
    verify_mldsa(
        address_hex,
        message,
        signature,
        "ML-DSA-87",
        ml_dsa_provider::ML_DSA_87_PUBLIC_KEY_BYTES,
        ml_dsa_provider::ML_DSA_87_SIGNATURE_BYTES,
        ml_dsa_provider::verify_mldsa87,
    )
}

/// Sign a message using an ML-DSA-87 seed private key.
pub fn sign_message_dilithium5(
    private_key_hex: &str,
    message: &[u8],
) -> Result<Vec<u8>, SignatureError> {
    sign_mldsa(private_key_hex, message, ml_dsa_provider::sign_mldsa87)
}
