// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum keypairs (ML-DSA, SLH-DSA, FN-DSA, ML-KEM): random
//! generation (`generate`), deterministic/import construction and secret
//! validation (`import`), and the shared keypair-assembly/address helpers
//! both sides use. Split out of the former single `pqc.rs` by responsibility.

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::{CurveType, KeyError, KeyPair, secure_hex_encode};

mod generate;
mod import;

pub(super) use generate::{
    generate_dilithium2_keypair, generate_dilithium3_keypair, generate_dilithium5_keypair,
    generate_fndsa512_keypair, generate_fndsa1024_keypair, generate_mlkem512_keypair,
    generate_mlkem768_keypair, generate_mlkem1024_keypair, generate_sphincs_keypair,
};
pub(super) use import::{
    FN_DSA_MNEMONIC_SEED_BYTES, SLH_DSA_MNEMONIC_SEED_BYTES, dilithium2_keypair_from_seed,
    dilithium3_keypair_from_seed, dilithium5_keypair_from_seed, fndsa512_keypair_from_seed,
    fndsa1024_keypair_from_seed, keypair_from_pqc_private_key, mlkem512_keypair_from_seed,
    mlkem768_keypair_from_seed, mlkem1024_keypair_from_seed, sphincs_keypair_from_seed,
    validate_pqc_secret_and_public,
};

fn pqc_keypair_from_parts(
    public_key: &[u8],
    secret_key: &[u8],
    curve_type: CurveType,
    hash_public_key_bytes: bool,
    private_key_prefix: &str,
) -> Result<KeyPair, KeyError> {
    let public_key_hex = hex::encode(public_key);
    let address = if hash_public_key_bytes {
        address_from_pqc_public_key_bytes(public_key)
    } else {
        address_from_pqc_public_key_hex(&public_key_hex)
    };
    let raw_private_key = secure_hex_encode(secret_key);
    let private_key = format!("{}{}:{}", private_key_prefix, *raw_private_key, public_key_hex);

    Ok(KeyPair {
        private_key: Zeroizing::new(private_key),
        public_key: public_key_hex.clone(),
        pqc_public_key: Some(public_key_hex),
        address,
        curve_type,
    })
}

fn address_from_pqc_public_key_bytes(public_key: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(public_key);
    format!("0x{}", hex::encode(hasher.finalize()))
}

fn address_from_pqc_public_key_hex(public_key_hex: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(public_key_hex.as_bytes());
    format!("0x{}", hex::encode(hasher.finalize()))
}
