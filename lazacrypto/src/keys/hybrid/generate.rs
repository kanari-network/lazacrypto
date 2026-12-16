// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Random hybrid keypair generation (fresh classical + PQC halves).

use crate::keys::{CurveType, KeyError, KeyPair, extract_raw_key};

use super::super::{classical, pqc};
use super::build_hybrid_keypair;

pub fn generate_hybrid_ed25519_dilithium3_keypair() -> Result<KeyPair, KeyError> {
    let ed25519_pair = classical::generate_ed25519_keypair()?;
    let dilithium3_pair = pqc::generate_dilithium3_keypair()?;
    build_hybrid_keypair(
        ed25519_pair.public_key,
        extract_raw_key(&ed25519_pair.private_key),
        &dilithium3_pair,
        CurveType::Ed25519Dilithium3,
    )
}

pub fn generate_hybrid_k256_dilithium3_keypair() -> Result<KeyPair, KeyError> {
    let k256_pair = classical::generate_k256_keypair()?;
    let dilithium3_pair = pqc::generate_dilithium3_keypair()?;
    build_hybrid_keypair(
        k256_pair.public_key,
        extract_raw_key(&k256_pair.private_key),
        &dilithium3_pair,
        CurveType::K256Dilithium3,
    )
}
