// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Classical curves (K256/P256/P384/P521/Ed25519): random generation
//! (`generate`), deterministic/import construction (`import`), and the
//! shared helpers both sides use (seed filling, keypair assembly,
//! private-key formatting, address derivation). Split out of the former
//! single `classical.rs` by responsibility.

use rand::TryRng;
use rand::rngs::SysRng;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::{CurveType, KeyError, KeyPair, LAZA_KEY_PREFIX, format_private_key};

mod generate;
mod import;

pub use generate::generate_ed25519_keypair;
pub(super) use generate::{
    generate_k256_keypair, generate_p256_keypair, generate_p384_keypair, generate_p521_keypair,
};
pub(super) use import::{
    keypair_from_ed25519_private_key, keypair_from_ed25519_raw, keypair_from_k256_private_key,
    keypair_from_k256_raw, keypair_from_mnemonic, keypair_from_p256_private_key,
    keypair_from_p256_raw, keypair_from_p384_private_key, keypair_from_p384_raw,
    keypair_from_p521_private_key, keypair_from_p521_raw,
};

/// Fill `seed` from the OS RNG, mapping failures to GenerationFailed.
fn fill_random_seed(seed: &mut [u8]) -> Result<(), KeyError> {
    SysRng
        .try_fill_bytes(seed)
        .map_err(|e| KeyError::GenerationFailed(format!("Failed to get OS randomness: {e}")))
}

/// Assemble a classical-curve KeyPair (no PQC component), deriving the
/// address from the public key hex. Single construction site for all
/// classical generate/import paths.
fn classical_keypair(
    curve_type: CurveType,
    private_key: Zeroizing<String>,
    public_key_hex: String,
) -> KeyPair {
    let address = address_from_public_key_hex(&public_key_hex);
    KeyPair { private_key, public_key: public_key_hex, pqc_public_key: None, address, curve_type }
}
fn formatted_private_key(
    original_private_key: Option<&str>,
    raw_private_key: &str,
) -> Zeroizing<String> {
    Zeroizing::new(match original_private_key {
        Some(private_key) if private_key.starts_with(LAZA_KEY_PREFIX) => private_key.to_string(),
        _ => format_private_key(raw_private_key),
    })
}

fn address_from_public_key_hex(public_key_hex: &str) -> String {
    let mut hasher = Sha3_256::default();
    hasher.update(public_key_hex.as_bytes());
    format!("0x{}", hex::encode(hasher.finalize()))
}
