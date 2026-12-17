// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Key Encapsulation Mechanism (KEM) support.
//!
//! ML-KEM (FIPS 203) via `signatures::providers::ml_kem`, all
//! three parameter sets (512/768/1024) through [`MlKemLevel`]; the
//! unparameterized helpers default to ML-KEM-768. This replaces the
//! former X25519 pseudo-KEM (raw ECDH with no KEM transform, KDF, or
//! implicit rejection, and Shor-vulnerable) — a breaking change:
//! private keys are 64-byte seeds at every level, and tampered
//! ciphertexts decapsulate to a pseudorandom secret instead of erroring
//! (FIPS 203 implicit rejection).
//!
//! Layout by responsibility: this module holds the size constants,
//! [`MlKemLevel`], and the keypair/encapsulation result types;
//! `keypair` builds `KemKeyPair`s (random or from seed); `encapsulate`
//! runs encapsulation/decapsulation plus the ML-DSA-65-authenticated
//! signed variant.

use std::fmt;

use zeroize::Zeroizing;

use crate::keys::CurveType;
use crate::signatures::providers::ml_kem::{
    ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES, ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_PUBLIC_KEY_BYTES, ML_KEM_1024_CIPHERTEXT_BYTES, ML_KEM_1024_PUBLIC_KEY_BYTES,
    ML_KEM_SEED_BYTES, ML_KEM_SHARED_SECRET_BYTES,
};

mod encapsulate;
mod keypair;

pub use encapsulate::{
    decapsulate, decapsulate_with_level, encapsulate, encapsulate_signed, encapsulate_with_level,
    verify_encapsulation,
};
pub use keypair::{
    generate_keypair, generate_keypair_with_level, keypair_from_seed, keypair_from_seed_with_level,
};

pub const MLKEM512_PUBLIC_KEY_BYTES: usize = ML_KEM_512_PUBLIC_KEY_BYTES;
pub const MLKEM512_CIPHERTEXT_BYTES: usize = ML_KEM_512_CIPHERTEXT_BYTES;
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = ML_KEM_768_PUBLIC_KEY_BYTES;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = ML_KEM_768_CIPHERTEXT_BYTES;
pub const MLKEM1024_PUBLIC_KEY_BYTES: usize = ML_KEM_1024_PUBLIC_KEY_BYTES;
pub const MLKEM1024_CIPHERTEXT_BYTES: usize = ML_KEM_1024_CIPHERTEXT_BYTES;
pub const MLKEM_PRIVATE_KEY_BYTES: usize = ML_KEM_SEED_BYTES;
pub const MLKEM768_PRIVATE_KEY_BYTES: usize = ML_KEM_SEED_BYTES;
pub const MLKEM_SHARED_SECRET_BYTES: usize = ML_KEM_SHARED_SECRET_BYTES;
pub const MLKEM768_SHARED_SECRET_BYTES: usize = ML_KEM_SHARED_SECRET_BYTES;

/// FIPS 203 ML-KEM parameter set. All sets share the 64-byte seed and
/// 32-byte shared-secret formats; only key/ciphertext sizes differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemLevel {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemLevel {
    #[must_use]
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::MlKem512 => MLKEM512_PUBLIC_KEY_BYTES,
            Self::MlKem768 => MLKEM768_PUBLIC_KEY_BYTES,
            Self::MlKem1024 => MLKEM1024_PUBLIC_KEY_BYTES,
        }
    }

    #[must_use]
    pub const fn ciphertext_bytes(self) -> usize {
        match self {
            Self::MlKem512 => MLKEM512_CIPHERTEXT_BYTES,
            Self::MlKem768 => MLKEM768_CIPHERTEXT_BYTES,
            Self::MlKem1024 => MLKEM1024_CIPHERTEXT_BYTES,
        }
    }

    /// Wallet curve type carrying keys of this level.
    #[must_use]
    pub const fn curve_type(self) -> CurveType {
        match self {
            Self::MlKem512 => CurveType::MlKem512,
            Self::MlKem768 => CurveType::MlKem768,
            Self::MlKem1024 => CurveType::MlKem1024,
        }
    }
}

/// ML-KEM-768 keypair. The private key is the 64-byte FIPS 203 seed,
/// zeroized on drop and redacted in `Debug`.
pub struct KemKeyPair {
    pub private_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .finish()
    }
}

/// One encapsulation: ML-KEM ciphertext plus the established shared
/// secret (redacted in `Debug`, zeroized on drop).
pub struct EncapsulationResult {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for EncapsulationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationResult")
            .field("ciphertext", &self.ciphertext)
            .field("shared_secret", &"<redacted>")
            .finish()
    }
}
