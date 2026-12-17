// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Top-level dispatch: route generate/seed/mnemonic/private-key
//! construction to the per-family constructors in `classical`, `pqc`,
//! and `hybrid`. Split out of `keys.rs` so the module root only
//! declares submodules, re-exports, and `KeyError`.

use bip39::Mnemonic;
use rand::TryRng;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

use crate::signatures::ml_dsa_provider::ML_DSA_SEED_BYTES;
use crate::signatures::ml_kem_provider::ML_KEM_SEED_BYTES;

use super::format::MAX_FORMATTED_PRIVATE_KEY_LEN;
use super::{CurveType, KeyError, KeyPair, classical, extract_raw_key, hybrid, mnemonic, pqc};

/// Generate a keypair for the specified curve type
pub fn generate_keypair(curve_type: CurveType) -> Result<KeyPair, KeyError> {
    match curve_type {
        CurveType::K256 => classical::generate_k256_keypair(),
        CurveType::P256 => classical::generate_p256_keypair(),
        CurveType::P384 => classical::generate_p384_keypair(),
        CurveType::P521 => classical::generate_p521_keypair(),
        CurveType::Ed25519 => classical::generate_ed25519_keypair(),
        CurveType::Dilithium2 => pqc::generate_dilithium2_keypair(),
        CurveType::Dilithium3 => pqc::generate_dilithium3_keypair(),
        CurveType::Dilithium5 => pqc::generate_dilithium5_keypair(),
        CurveType::SphincsPlusSha256Robust => pqc::generate_sphincs_keypair(),
        CurveType::FnDsa512 => pqc::generate_fndsa512_keypair(),
        CurveType::FnDsa1024 => pqc::generate_fndsa1024_keypair(),
        CurveType::MlKem512 => pqc::generate_mlkem512_keypair(),
        CurveType::MlKem768 => pqc::generate_mlkem768_keypair(),
        CurveType::MlKem1024 => pqc::generate_mlkem1024_keypair(),
        CurveType::Ed25519Dilithium3 => hybrid::generate_hybrid_ed25519_dilithium3_keypair(),
        CurveType::K256Dilithium3 => hybrid::generate_hybrid_k256_dilithium3_keypair(),
        CurveType::P384MlKem1024 => hybrid::generate_p384_mlkem1024_keypair(),
        // No key material exists for session identities: log in to create one.
        CurveType::ZkLogin => Err(KeyError::GenerationFailed(
            "ZkLogin has no keypair to generate (OIDC session identity)".to_string(),
        )),
    }
}

/// Generate a keypair from a mnemonic phrase
pub fn keypair_from_mnemonic(phrase: &str, curve_type: CurveType) -> Result<KeyPair, KeyError> {
    classical::keypair_from_mnemonic(phrase, curve_type)
}

/// Generate a keypair deterministically from seed material.
///
/// `seed` must hold at least 64 bytes (e.g. a BIP39 seed from
/// `bip39::Mnemonic::to_seed`). Every curve derives its own domain-separated
/// sub-seed from the full seed, so the same seed always reproduces the same
/// keypair for a given curve while different curves get independent keys.
pub fn keypair_from_seed(seed: &[u8], curve_type: CurveType) -> Result<KeyPair, KeyError> {
    if seed.len() < 64 {
        return Err(KeyError::GenerationFailed(
            "Seed material must be at least 64 bytes".to_string(),
        ));
    }
    match curve_type {
        CurveType::K256 => {
            let s = mnemonic::derive_classical_seed(seed, "K256");
            classical::keypair_from_k256_raw(s.as_ref(), false)
        }
        CurveType::P256 => {
            let s = mnemonic::derive_classical_seed(seed, "P256");
            classical::keypair_from_p256_raw(s.as_ref(), false)
        }
        CurveType::P384 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "P384", 48);
            classical::keypair_from_p384_raw(s.as_ref(), false)
        }
        CurveType::P521 => {
            // 66-byte scalars span 528 bits; mask to 521 bits so the
            // derived candidate is a valid scalar (see classical.rs).
            let mut s = mnemonic::derive_mnemonic_seed(seed, "P521", 66);
            s[0] &= 0x01;
            classical::keypair_from_p521_raw(&s, false)
        }
        CurveType::Ed25519 => {
            let s = mnemonic::derive_classical_seed(seed, "Ed25519");
            classical::keypair_from_ed25519_raw(s.as_ref(), false)
        }
        CurveType::Dilithium2 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-DSA-44", ML_DSA_SEED_BYTES);
            pqc::dilithium2_keypair_from_seed(&s)
        }
        CurveType::Dilithium3 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-DSA-65", ML_DSA_SEED_BYTES);
            pqc::dilithium3_keypair_from_seed(&s)
        }
        CurveType::Dilithium5 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-DSA-87", ML_DSA_SEED_BYTES);
            pqc::dilithium5_keypair_from_seed(&s)
        }
        CurveType::SphincsPlusSha256Robust => {
            let s = mnemonic::derive_mnemonic_seed(
                seed,
                "SLH-DSA-SHA2-256f",
                pqc::SLH_DSA_MNEMONIC_SEED_BYTES,
            );
            pqc::sphincs_keypair_from_seed(&s)
        }
        CurveType::FnDsa512 => {
            let s =
                mnemonic::derive_mnemonic_seed(seed, "FN-DSA-512", pqc::FN_DSA_MNEMONIC_SEED_BYTES);
            pqc::fndsa512_keypair_from_seed(&s)
        }
        CurveType::FnDsa1024 => {
            let s = mnemonic::derive_mnemonic_seed(
                seed,
                "FN-DSA-1024",
                pqc::FN_DSA_MNEMONIC_SEED_BYTES,
            );
            pqc::fndsa1024_keypair_from_seed(&s)
        }
        CurveType::MlKem512 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-KEM-512", ML_KEM_SEED_BYTES);
            pqc::mlkem512_keypair_from_seed(&s)
        }
        CurveType::MlKem768 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-KEM-768", ML_KEM_SEED_BYTES);
            pqc::mlkem768_keypair_from_seed(&s)
        }
        CurveType::MlKem1024 => {
            let s = mnemonic::derive_mnemonic_seed(seed, "ML-KEM-1024", ML_KEM_SEED_BYTES);
            pqc::mlkem1024_keypair_from_seed(&s)
        }
        CurveType::Ed25519Dilithium3 => hybrid::hybrid_ed25519_dilithium3_from_seed(seed),
        CurveType::K256Dilithium3 => hybrid::hybrid_k256_dilithium3_from_seed(seed),
        CurveType::P384MlKem1024 => hybrid::keypair_from_p384_mlkem1024_seed(seed),
        CurveType::ZkLogin => Err(KeyError::GenerationFailed(
            "ZkLogin has no keypair to derive (OIDC session identity)".to_string(),
        )),
    }
}

/// Generate a keypair from a private key
pub fn keypair_from_private_key(
    private_key: &str,
    curve_type: CurveType,
) -> Result<KeyPair, KeyError> {
    if private_key.len() > MAX_FORMATTED_PRIVATE_KEY_LEN {
        return Err(KeyError::InvalidPrivateKey);
    }

    // Remove laza prefix if present
    let raw_private_key = extract_raw_key(private_key);

    match curve_type {
        CurveType::K256 => classical::keypair_from_k256_private_key(private_key, raw_private_key),
        CurveType::P256 => classical::keypair_from_p256_private_key(private_key, raw_private_key),
        CurveType::P384 => classical::keypair_from_p384_private_key(private_key, raw_private_key),
        CurveType::P521 => classical::keypair_from_p521_private_key(private_key, raw_private_key),
        CurveType::Ed25519 => {
            classical::keypair_from_ed25519_private_key(private_key, raw_private_key)
        }
        // Post-quantum imports: require public key be stored alongside secret when possible.
        CurveType::Dilithium2
        | CurveType::Dilithium3
        | CurveType::Dilithium5
        | CurveType::SphincsPlusSha256Robust
        | CurveType::FnDsa512
        | CurveType::FnDsa1024
        | CurveType::MlKem512
        | CurveType::MlKem768
        | CurveType::MlKem1024 => {
            pqc::keypair_from_pqc_private_key(private_key, raw_private_key, curve_type)
        }
        CurveType::Ed25519Dilithium3 | CurveType::K256Dilithium3 => {
            hybrid::keypair_from_hybrid_private_key(private_key, raw_private_key, curve_type)
        }
        CurveType::P384MlKem1024 => hybrid::keypair_from_p384_mlkem1024_private_key(private_key),
        CurveType::ZkLogin => Err(KeyError::InvalidPrivateKey),
    }
}

/// Generate a mnemonic phrase with the specified word count
pub fn generate_mnemonic(word_count: usize) -> Result<String, KeyError> {
    let entropy_bits = match word_count {
        12 => 128,
        24 => 256,
        _ => {
            return Err(KeyError::GenerationFailed(format!(
                "Unsupported word count: {}",
                word_count
            )));
        }
    };
    let mut entropy = Zeroizing::new(vec![0u8; entropy_bits / 8]);

    SysRng
        .try_fill_bytes(&mut entropy)
        .map_err(|e| KeyError::GenerationFailed(format!("Failed to get OS randomness: {e}")))?;

    let mnemonic =
        Mnemonic::from_entropy(&entropy).map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Struct representing an imported wallet with private key, public key, and address
pub struct ImportedWallet {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub address: String,
}

/// Import a wallet from a seed phrase
pub fn import_from_seed_phrase(
    phrase: &str,
    curve_type: CurveType,
) -> Result<ImportedWallet, String> {
    match keypair_from_mnemonic(phrase, curve_type) {
        Ok(keypair) => Ok(ImportedWallet {
            private_key: keypair.export_private_key_secure(),
            public_key: keypair.get_public_key().to_string(),
            address: keypair.get_address().to_string(),
        }),
        Err(e) => Err(e.to_string()),
    }
}

/// Import a wallet from a private key
pub fn import_from_private_key(
    private_key: &str,
    curve_type: CurveType,
) -> Result<ImportedWallet, String> {
    match keypair_from_private_key(private_key, curve_type) {
        Ok(keypair) => Ok(ImportedWallet {
            private_key: keypair.export_private_key_secure(),
            public_key: keypair.get_public_key().to_string(),
            address: keypair.get_address().to_string(),
        }),
        Err(e) => Err(e.to_string()),
    }
}
