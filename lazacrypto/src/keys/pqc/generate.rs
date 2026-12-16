// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Random post-quantum keypair generation (fresh provider randomness).

#[cfg(feature = "slh-dsa")]
use crate::signatures::slh_dsa_provider::generate_slh_dsa_sha2_256f_keypair_bytes;

use crate::keys::{
    CurveType, KeyError, KeyPair, LAZAFN_DSA_PREFIX, LAZAMLDSA_PREFIX, LAZAMLKEM_PREFIX,
};
use crate::signatures::fn_dsa_provider::{
    generate_fndsa512_keypair_bytes, generate_fndsa1024_keypair_bytes,
};
use crate::signatures::ml_dsa_provider::{
    generate_mldsa44_keypair_bytes, generate_mldsa65_keypair_bytes, generate_mldsa87_keypair_bytes,
};
use crate::signatures::ml_kem_provider::{
    generate_mlkem512_keypair_bytes, generate_mlkem768_keypair_bytes,
    generate_mlkem1024_keypair_bytes,
};

use super::pqc_keypair_from_parts;

pub(crate) fn generate_dilithium2_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_mldsa44_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::Dilithium2, true, LAZAMLDSA_PREFIX)
}

pub(crate) fn generate_dilithium3_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_mldsa65_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::Dilithium3, true, LAZAMLDSA_PREFIX)
}

pub(crate) fn generate_dilithium5_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_mldsa87_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::Dilithium5, true, LAZAMLDSA_PREFIX)
}

pub(crate) fn generate_sphincs_keypair() -> Result<KeyPair, KeyError> {
    #[cfg(feature = "slh-dsa")]
    {
        let (public_key, secret_key) = generate_slh_dsa_sha2_256f_keypair_bytes()
            .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
        pqc_keypair_from_parts(
            &public_key,
            &secret_key,
            CurveType::SphincsPlusSha256Robust,
            false,
            crate::keys::LAZASLHDSA_PREFIX,
        )
    }

    #[cfg(not(feature = "slh-dsa"))]
    {
        Err(KeyError::GenerationFailed(
            "SphincsPlusSha256Robust requires slh-dsa or pqc feature".to_string(),
        ))
    }
}

pub(crate) fn generate_fndsa512_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_fndsa512_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::FnDsa512, true, LAZAFN_DSA_PREFIX)
}

pub(crate) fn generate_fndsa1024_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) = generate_fndsa1024_keypair_bytes()
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::FnDsa1024, true, LAZAFN_DSA_PREFIX)
}

pub(crate) fn generate_mlkem512_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_mlkem512_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::MlKem512, true, LAZAMLKEM_PREFIX)
}

pub(crate) fn generate_mlkem768_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) =
        generate_mlkem768_keypair_bytes().map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::MlKem768, true, LAZAMLKEM_PREFIX)
}

pub(crate) fn generate_mlkem1024_keypair() -> Result<KeyPair, KeyError> {
    let (public_key, secret_key) = generate_mlkem1024_keypair_bytes()
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, CurveType::MlKem1024, true, LAZAMLKEM_PREFIX)
}
