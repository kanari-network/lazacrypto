// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Random PQC KEM keypair generation (ML-KEM).

use crate::keys::{CurveType, KeyError, KeyPair, LAZAMLKEM_PREFIX};
use crate::signatures::ml_kem_provider::{
    generate_mlkem512_keypair_bytes, generate_mlkem768_keypair_bytes,
    generate_mlkem1024_keypair_bytes,
};

use super::pqc_keypair_from_parts;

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
