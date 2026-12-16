// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Encapsulation/decapsulation at every ML-KEM level (768 by default),
//! plus the ML-DSA-65-authenticated signed variant.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::SignatureError;
use crate::signatures::providers::ml_dsa::{sign_mldsa65, verify_mldsa65};
use crate::signatures::providers::ml_kem::{
    decapsulate_mlkem512, decapsulate_mlkem768, decapsulate_mlkem1024, encapsulate_mlkem512,
    encapsulate_mlkem768, encapsulate_mlkem1024,
};

use super::{EncapsulationResult, MlKemLevel};

/// Encapsulate a shared secret to a recipient's public key at `level`.
pub fn encapsulate_with_level(
    level: MlKemLevel,
    recipient_public_key: &[u8],
) -> Result<EncapsulationResult, SignatureError> {
    let (ciphertext, shared_secret) = match level {
        MlKemLevel::MlKem512 => encapsulate_mlkem512(recipient_public_key)?,
        MlKemLevel::MlKem768 => encapsulate_mlkem768(recipient_public_key)?,
        MlKemLevel::MlKem1024 => encapsulate_mlkem1024(recipient_public_key)?,
    };
    Ok(EncapsulationResult { ciphertext, shared_secret })
}

/// Decapsulate at `level` using the 64-byte seed private key. The level
/// must be named explicitly: seeds are 64 bytes at every level, so the
/// level cannot be inferred from the seed. Length-malformed ciphertexts
/// are rejected; well-formed but tampered ciphertexts yield a
/// pseudorandom secret (implicit rejection), never the original secret.
pub fn decapsulate_with_level(
    level: MlKemLevel,
    private_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SignatureError> {
    match level {
        MlKemLevel::MlKem512 => decapsulate_mlkem512(private_key, ciphertext),
        MlKemLevel::MlKem768 => decapsulate_mlkem768(private_key, ciphertext),
        MlKemLevel::MlKem1024 => decapsulate_mlkem1024(private_key, ciphertext),
    }
}

/// Encapsulate a shared secret to a recipient's ML-KEM-768 public key.
pub fn encapsulate(recipient_public_key: &[u8]) -> Result<EncapsulationResult, SignatureError> {
    encapsulate_with_level(MlKemLevel::MlKem768, recipient_public_key)
}

/// Decapsulate an ML-KEM-768 ciphertext using the 64-byte seed private key.
pub fn decapsulate(
    private_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SignatureError> {
    decapsulate_with_level(MlKemLevel::MlKem768, private_key, ciphertext)
}

/// Domain separator for signed encapsulations. Renamed from the
/// pre-rename value when the `kanari*` naming was purged: signatures
/// produced under the old domain no longer verify (breaking, by design).
const SIGNED_ENCAP_DOMAIN: &[u8] = b"laza-mlkem768-encap-v1";

fn signed_encap_message(recipient_public_key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    // Recipient key enters fixed-width (SHA-256) so the variable-length
    // ciphertext suffix stays unambiguous.
    let mut message = Vec::with_capacity(SIGNED_ENCAP_DOMAIN.len() + 32 + ciphertext.len());
    message.extend_from_slice(SIGNED_ENCAP_DOMAIN);
    message.extend_from_slice(&Sha256::digest(recipient_public_key));
    message.extend_from_slice(ciphertext);
    message
}

/// Encapsulate to `recipient_public_key` and sign the ciphertext with an
/// ML-DSA-65 seed (32 bytes). Returns the encapsulation and signature.
pub fn encapsulate_signed(
    recipient_public_key: &[u8],
    signer_seed: &[u8],
) -> Result<(EncapsulationResult, Vec<u8>), SignatureError> {
    let encapsulation = encapsulate(recipient_public_key)?;
    let message = signed_encap_message(recipient_public_key, &encapsulation.ciphertext);
    let signature = sign_mldsa65(signer_seed, &message)?;
    Ok((encapsulation, signature))
}

/// Verify a signed encapsulation: `signer_public_key` (ML-DSA-65) must
/// have signed `ciphertext` bound to `recipient_public_key`.
pub fn verify_encapsulation(
    recipient_public_key: &[u8],
    ciphertext: &[u8],
    signature: &[u8],
    signer_public_key: &[u8],
) -> Result<bool, SignatureError> {
    let message = signed_encap_message(recipient_public_key, ciphertext);
    verify_mldsa65(signer_public_key, &message, signature)
}
