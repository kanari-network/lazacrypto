// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! ML-KEM keypair construction: fresh random generation and
//! deterministic derivation from the 64-byte FIPS 203 seed.

use crate::SignatureError;
use crate::signatures::providers::ml_kem::{
    generate_mlkem512_keypair_bytes, generate_mlkem768_keypair_bytes,
    generate_mlkem1024_keypair_bytes, mlkem512_keypair_from_seed as mlkem512_bytes_from_seed,
    mlkem768_keypair_from_seed as mlkem768_bytes_from_seed,
    mlkem1024_keypair_from_seed as mlkem1024_bytes_from_seed,
};

use super::{KemKeyPair, MlKemLevel};

/// Generate a fresh keypair at `level` from OS randomness.
pub fn generate_keypair_with_level(level: MlKemLevel) -> Result<KemKeyPair, SignatureError> {
    let (public_key, private_key) = match level {
        MlKemLevel::MlKem512 => generate_mlkem512_keypair_bytes()?,
        MlKemLevel::MlKem768 => generate_mlkem768_keypair_bytes()?,
        MlKemLevel::MlKem1024 => generate_mlkem1024_keypair_bytes()?,
    };
    Ok(KemKeyPair { private_key, public_key })
}

/// Deterministic keypair at `level` from a 64-byte FIPS 203 seed.
pub fn keypair_from_seed_with_level(
    level: MlKemLevel,
    seed: &[u8],
) -> Result<KemKeyPair, SignatureError> {
    let (public_key, private_key) = match level {
        MlKemLevel::MlKem512 => mlkem512_bytes_from_seed(seed)?,
        MlKemLevel::MlKem768 => mlkem768_bytes_from_seed(seed)?,
        MlKemLevel::MlKem1024 => mlkem1024_bytes_from_seed(seed)?,
    };
    Ok(KemKeyPair { private_key, public_key })
}

/// Generate a fresh ML-KEM-768 keypair from OS randomness.
pub fn generate_keypair() -> Result<KemKeyPair, SignatureError> {
    generate_keypair_with_level(MlKemLevel::MlKem768)
}

/// Deterministic ML-KEM-768 keypair from a 64-byte FIPS 203 seed.
pub fn keypair_from_seed(seed: &[u8]) -> Result<KemKeyPair, SignatureError> {
    keypair_from_seed_with_level(MlKemLevel::MlKem768, seed)
}
