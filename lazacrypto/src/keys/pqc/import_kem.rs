// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic PQC KEM keypair construction (ML-KEM).

use zeroize::Zeroizing;

use crate::keys::{CurveType, KeyError, KeyPair, LAZAMLKEM_PREFIX};
use crate::signatures::ml_kem_provider::{
    ML_KEM_SEED_BYTES, mlkem512_keypair_from_seed as mlkem512_bytes_from_seed,
    mlkem768_keypair_from_seed as mlkem768_keypair_bytes_from_seed,
    mlkem1024_keypair_from_seed as mlkem1024_bytes_from_seed,
};

use super::pqc_keypair_from_parts;

type MlkemDeriveFn = fn(&[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), crate::SignatureError>;

fn mlkem_keypair_from_seed_with(
    seed: &[u8],
    curve_type: CurveType,
    derive: MlkemDeriveFn,
) -> Result<KeyPair, KeyError> {
    if seed.len() != ML_KEM_SEED_BYTES {
        return Err(KeyError::InvalidPrivateKey);
    }
    let (public_key, secret_key) =
        derive(seed).map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    pqc_keypair_from_parts(&public_key, &secret_key, curve_type, true, LAZAMLKEM_PREFIX)
}

pub(crate) fn mlkem512_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    mlkem_keypair_from_seed_with(seed, CurveType::MlKem512, mlkem512_bytes_from_seed)
}

pub(crate) fn mlkem768_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    mlkem_keypair_from_seed_with(seed, CurveType::MlKem768, mlkem768_keypair_bytes_from_seed)
}

pub(crate) fn mlkem1024_keypair_from_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    mlkem_keypair_from_seed_with(seed, CurveType::MlKem1024, mlkem1024_bytes_from_seed)
}
