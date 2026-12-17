// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Common PQC private-key import and secret/public validation.

use zeroize::Zeroizing;

use crate::keys::{
    CurveType, KeyError, KeyPair, LAZAFN_DSA_PREFIX, LAZAMLDSA_PREFIX, LAZAMLKEM_PREFIX,
    LAZAPQC_PREFIX, LAZASLHDSA_PREFIX,
};
use crate::signatures::fn_dsa_provider::{
    validate_fndsa512_secret_public, validate_fndsa1024_secret_public,
};
use crate::signatures::ml_dsa_provider::{
    ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES,
    derive_mldsa44_public_key, derive_mldsa65_public_key, derive_mldsa87_public_key,
};
use crate::signatures::ml_kem_provider::{
    ML_KEM_512_PUBLIC_KEY_BYTES, ML_KEM_768_PUBLIC_KEY_BYTES, ML_KEM_1024_PUBLIC_KEY_BYTES,
    derive_mlkem512_public_key, derive_mlkem768_public_key, derive_mlkem1024_public_key,
};

use super::{address_from_pqc_public_key_bytes, address_from_pqc_public_key_hex};

pub(crate) fn keypair_from_pqc_private_key(
    private_key: &str,
    raw_private_key: &str,
    curve_type: CurveType,
) -> Result<KeyPair, KeyError> {
    let raw_for_pqc = raw_private_key.strip_prefix(LAZAMLDSA_PREFIX).unwrap_or(raw_private_key);
    let raw_for_pqc = raw_for_pqc.strip_prefix(LAZASLHDSA_PREFIX).unwrap_or(raw_for_pqc);
    let raw_for_pqc = raw_for_pqc.strip_prefix(LAZAFN_DSA_PREFIX).unwrap_or(raw_for_pqc);
    let raw_for_pqc = raw_for_pqc.strip_prefix(LAZAMLKEM_PREFIX).unwrap_or(raw_for_pqc);
    let raw_for_pqc = raw_for_pqc.strip_prefix(LAZAPQC_PREFIX).unwrap_or(raw_for_pqc);
    let Some((secret_hex, public_key_hex)) = raw_for_pqc.split_once(':') else {
        return Err(KeyError::InvalidPrivateKey);
    };

    let secret_bytes = hex::decode(secret_hex).map_err(|_| KeyError::InvalidPrivateKey)?;
    let public_key_bytes = hex::decode(public_key_hex).map_err(|_| KeyError::InvalidPrivateKey)?;
    validate_pqc_secret_and_public(&secret_bytes, &public_key_bytes, curve_type)?;
    let address = match curve_type {
        CurveType::Dilithium2 | CurveType::Dilithium3 | CurveType::Dilithium5 => {
            address_from_pqc_public_key_bytes(&public_key_bytes)
        }
        CurveType::SphincsPlusSha256Robust => address_from_pqc_public_key_hex(public_key_hex),
        CurveType::FnDsa512
        | CurveType::FnDsa1024
        | CurveType::MlKem512
        | CurveType::MlKem768
        | CurveType::MlKem1024 => address_from_pqc_public_key_bytes(&public_key_bytes),
        _ => return Err(KeyError::InvalidPrivateKey),
    };
    let formatted_private_key = if private_key.starts_with(LAZAMLDSA_PREFIX)
        || private_key.starts_with(LAZASLHDSA_PREFIX)
        || private_key.starts_with(LAZAFN_DSA_PREFIX)
        || private_key.starts_with(LAZAMLKEM_PREFIX)
        || private_key.starts_with(LAZAPQC_PREFIX)
    {
        private_key.to_string()
    } else {
        format!("{}{}", LAZAPQC_PREFIX, raw_for_pqc)
    };

    Ok(KeyPair {
        private_key: Zeroizing::new(formatted_private_key),
        public_key: public_key_hex.to_string(),
        pqc_public_key: Some(public_key_hex.to_string()),
        address,
        curve_type,
    })
}

pub(crate) fn validate_pqc_secret_and_public(
    secret_bytes: &[u8],
    public_key_bytes: &[u8],
    curve_type: CurveType,
) -> Result<(), KeyError> {
    let expected_public_key_len = match curve_type {
        CurveType::Dilithium2 => ML_DSA_44_PUBLIC_KEY_BYTES,
        CurveType::Dilithium3 => ML_DSA_65_PUBLIC_KEY_BYTES,
        CurveType::Dilithium5 => ML_DSA_87_PUBLIC_KEY_BYTES,
        CurveType::SphincsPlusSha256Robust => {
            return super::import_signing::validate_slh_dsa_secret_public(
                secret_bytes,
                public_key_bytes,
            );
        }
        CurveType::FnDsa512 => {
            return validate_fndsa512_secret_public(secret_bytes, public_key_bytes)
                .map_err(|_| KeyError::InvalidPrivateKey);
        }
        CurveType::FnDsa1024 => {
            return validate_fndsa1024_secret_public(secret_bytes, public_key_bytes)
                .map_err(|_| KeyError::InvalidPrivateKey);
        }
        CurveType::MlKem512 => ML_KEM_512_PUBLIC_KEY_BYTES,
        CurveType::MlKem768 => ML_KEM_768_PUBLIC_KEY_BYTES,
        CurveType::MlKem1024 => ML_KEM_1024_PUBLIC_KEY_BYTES,
        _ => return Err(KeyError::InvalidPrivateKey),
    };

    if public_key_bytes.len() != expected_public_key_len {
        return Err(KeyError::InvalidPrivateKey);
    }

    let derived_public_key = match curve_type {
        CurveType::Dilithium2 => derive_mldsa44_public_key(secret_bytes),
        CurveType::Dilithium3 => derive_mldsa65_public_key(secret_bytes),
        CurveType::Dilithium5 => derive_mldsa87_public_key(secret_bytes),
        CurveType::MlKem512 => derive_mlkem512_public_key(secret_bytes),
        CurveType::MlKem768 => derive_mlkem768_public_key(secret_bytes),
        CurveType::MlKem1024 => derive_mlkem1024_public_key(secret_bytes),
        _ => return Err(KeyError::InvalidPrivateKey),
    }
    .map_err(|_| KeyError::InvalidPrivateKey)?;

    if derived_public_key.as_slice() != public_key_bytes {
        return Err(KeyError::InvalidPrivateKey);
    }
    Ok(())
}
