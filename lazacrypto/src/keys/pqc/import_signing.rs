// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic PQC signature keypair construction (ML-DSA/SLH-DSA/FN-DSA).

#[cfg(feature = "slh-dsa")]
use crate::signatures::slh_dsa_provider::validate_slh_dsa_sha2_256f_secret_public;

use crate::keys::{
    CurveType, KeyError, KeyPair, LAZAFN_DSA_PREFIX, LAZAMLDSA_PREFIX, LAZASLHDSA_PREFIX,
};
use crate::signatures::fn_dsa_provider::{
    generate_fndsa512_keypair_bytes_from_seed, generate_fndsa1024_keypair_bytes_from_seed,
};
use crate::signatures::ml_dsa_provider::{
    ML_DSA_SEED_BYTES, derive_mldsa44_public_key, derive_mldsa65_public_key,
    derive_mldsa87_public_key,
};

use super::pqc_keypair_from_parts;

pub(crate) const SLH_DSA_MNEMONIC_SEED_BYTES: usize = 96;
pub(crate) const FN_DSA_MNEMONIC_SEED_BYTES: usize = 48;

pub(crate) fn dilithium2_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    if seed.len() != ML_DSA_SEED_BYTES {
        return Err(KeyError::InvalidPrivateKey);
    }
    let public_key = derive_mldsa44_public_key(seed).map_err(|_| KeyError::InvalidPrivateKey)?;
    pqc_keypair_from_parts(&public_key, seed, CurveType::Dilithium2, true, LAZAMLDSA_PREFIX)
}

pub(crate) fn dilithium3_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    if seed.len() != ML_DSA_SEED_BYTES {
        return Err(KeyError::InvalidPrivateKey);
    }
    let public_key = derive_mldsa65_public_key(seed).map_err(|_| KeyError::InvalidPrivateKey)?;
    pqc_keypair_from_parts(&public_key, seed, CurveType::Dilithium3, true, LAZAMLDSA_PREFIX)
}

pub(crate) fn dilithium5_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    if seed.len() != ML_DSA_SEED_BYTES {
        return Err(KeyError::InvalidPrivateKey);
    }
    let public_key = derive_mldsa87_public_key(seed).map_err(|_| KeyError::InvalidPrivateKey)?;
    pqc_keypair_from_parts(&public_key, seed, CurveType::Dilithium5, true, LAZAMLDSA_PREFIX)
}

#[cfg(feature = "slh-dsa")]
pub(crate) fn sphincs_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    use slh_dsa::{Sha2_256f, SigningKey, signature::Keypair as _};
    if seed.len() != SLH_DSA_MNEMONIC_SEED_BYTES {
        return Err(KeyError::InvalidPrivateKey);
    }
    let signing_key =
        SigningKey::<Sha2_256f>::slh_keygen_internal(&seed[0..32], &seed[32..64], &seed[64..96]);
    let public_key = signing_key.verifying_key().to_bytes();
    let secret_key = signing_key.to_bytes();
    pqc_keypair_from_parts(
        public_key.as_slice(),
        secret_key.as_slice(),
        CurveType::SphincsPlusSha256Robust,
        false,
        LAZASLHDSA_PREFIX,
    )
}

#[cfg(not(feature = "slh-dsa"))]
pub(crate) fn sphincs_keypair_from_seed(_seed: &[u8]) -> Result<KeyPair, KeyError> {
    Err(KeyError::GenerationFailed(
        "SphincsPlusSha256Robust requires slh-dsa or pqc feature".to_string(),
    ))
}

pub(crate) fn fndsa512_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    if seed.is_empty() {
        return Err(KeyError::InvalidPrivateKey);
    }
    let (public_key, secret_key) = generate_fndsa512_keypair_bytes_from_seed(seed)
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::FnDsa512, true, LAZAFN_DSA_PREFIX)
}

pub(crate) fn fndsa1024_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    if seed.is_empty() {
        return Err(KeyError::InvalidPrivateKey);
    }
    let (public_key, secret_key) = generate_fndsa1024_keypair_bytes_from_seed(seed)
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::FnDsa1024, true, LAZAFN_DSA_PREFIX)
}

pub(crate) fn validate_slh_dsa_secret_public(
    secret_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), KeyError> {
    #[cfg(feature = "slh-dsa")]
    {
        validate_slh_dsa_sha2_256f_secret_public(secret_bytes, public_key_bytes)
            .map_err(|_| KeyError::InvalidPrivateKey)
    }
    #[cfg(not(feature = "slh-dsa"))]
    {
        let _ = (secret_bytes, public_key_bytes);
        Err(KeyError::InvalidPrivateKey)
    }
}
