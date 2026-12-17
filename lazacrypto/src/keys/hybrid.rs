// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid schemes (classical + PQC).
//!
//! - Signature hybrids: Ed25519/K256 + ML-DSA-65 (`generate`, `import`)
//! - KEM hybrids: P-384 ECDH + ML-KEM-1024 (`p384_mlkem1024`)
//!
//! Add future hybrid schemes under this module.

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::{CurveType, KeyError, KeyPair, LAZAHYBRID_PREFIX};

mod generate;
mod import;
mod p384_mlkem1024;

pub use generate::{
    generate_hybrid_ed25519_dilithium3_keypair, generate_hybrid_k256_dilithium3_keypair,
};
pub(super) use import::{
    hybrid_ed25519_dilithium3_from_seed, hybrid_k256_dilithium3_from_seed,
    keypair_from_hybrid_private_key,
};
pub use p384_mlkem1024::{
    decapsulate_p384_mlkem1024, encapsulate_p384_mlkem1024, generate_p384_mlkem1024_keypair,
    keypair_from_p384_mlkem1024_private_key, keypair_from_p384_mlkem1024_seed,
};

fn build_hybrid_keypair(
    classical_public_key: String,
    classical_private_key: &str,
    pqc_pair: &KeyPair,
    curve_type: CurveType,
) -> Result<KeyPair, KeyError> {
    let combined_public = format!("{}:{}", classical_public_key, pqc_pair.public_key);
    let combined_private =
        format!("{}{}:{}", LAZAHYBRID_PREFIX, classical_private_key, pqc_pair.private_key.as_str());

    Ok(KeyPair {
        private_key: Zeroizing::new(combined_private),
        public_key: combined_public.clone(),
        pqc_public_key: Some(pqc_pair.public_key.clone()),
        address: address_from_combined_public(&combined_public),
        curve_type,
    })
}

fn address_from_combined_public(combined_public: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(combined_public.as_bytes());
    format!("0x{}", hex::encode(hasher.finalize()))
}
