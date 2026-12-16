// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Random classical keypair generation (fresh OS entropy per curve).

use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use k256::{
    PublicKey as K256PublicKey, SecretKey as K256SecretKey,
    ecdsa::{SigningKey as K256SigningKey, VerifyingKey as K256VerifyingKey},
    elliptic_curve::sec1::ToSec1Point,
};
use p256::{
    SecretKey as P256SecretKey,
    ecdsa::{SigningKey, VerifyingKey},
};
use p384::{
    SecretKey as P384SecretKey,
    ecdsa::{SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey},
};
use p521::{
    SecretKey as P521SecretKey,
    ecdsa::{SigningKey as P521SigningKey, VerifyingKey as P521VerifyingKey},
};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{CurveType, KeyError, KeyPair, LAZA_KEY_PREFIX};

use super::super::{secure_hex_encode, skip_uncompressed_point_prefix};
use super::{classical_keypair, fill_random_seed};

pub(crate) fn generate_k256_keypair() -> Result<KeyPair, KeyError> {
    let mut seed = [0u8; 32];
    fill_random_seed(&mut seed)?;

    let secret_key = K256SecretKey::from_slice(&seed)
        .map_err(|_| KeyError::GenerationFailed("Invalid K256 seed".to_string()))?;

    seed.zeroize();

    let signing_key = K256SigningKey::from(&secret_key);
    let public_key = K256PublicKey::from(K256VerifyingKey::from(&signing_key));
    let encoded_point = public_key.to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(encoded_point.as_bytes()));
    let mut secret_bytes = signing_key.to_bytes();
    let raw_private_key = secure_hex_encode(&secret_bytes);

    secret_bytes.as_mut_slice().zeroize();
    let mut secret_bytes_mut = secret_bytes.to_vec();
    secret_bytes_mut.zeroize();

    Ok(classical_keypair(
        CurveType::K256,
        Zeroizing::new(format!("{}{}", LAZA_KEY_PREFIX, *raw_private_key)),
        public_key_hex,
    ))
}

pub(crate) fn generate_p256_keypair() -> Result<KeyPair, KeyError> {
    let mut seed = [0u8; 32];
    fill_random_seed(&mut seed)?;

    let secret_key = P256SecretKey::from_slice(&seed)
        .map_err(|_| KeyError::GenerationFailed("Invalid P256 seed".to_string()))?;

    seed.zeroize();

    let signing_key = SigningKey::from(&secret_key);
    let public_key = VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let mut secret_bytes = secret_key.to_bytes();
    let raw_private_key = secure_hex_encode(&secret_bytes);

    secret_bytes.as_mut_slice().zeroize();
    let mut secret_bytes_mut = secret_bytes.to_vec();
    secret_bytes_mut.zeroize();

    Ok(classical_keypair(
        CurveType::P256,
        Zeroizing::new(format!("{}{}", LAZA_KEY_PREFIX, *raw_private_key)),
        public_key_hex,
    ))
}

pub(crate) fn generate_p384_keypair() -> Result<KeyPair, KeyError> {
    let mut seed = [0u8; 48];
    fill_random_seed(&mut seed)?;

    let secret_key = P384SecretKey::from_slice(&seed)
        .map_err(|_| KeyError::GenerationFailed("Invalid P384 seed".to_string()))?;

    seed.zeroize();

    let signing_key = P384SigningKey::from(&secret_key);
    let public_key = P384VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let mut secret_bytes = secret_key.to_bytes();
    let raw_private_key = secure_hex_encode(&secret_bytes);

    secret_bytes.as_mut_slice().zeroize();
    let mut secret_bytes_mut = secret_bytes.to_vec();
    secret_bytes_mut.zeroize();

    Ok(classical_keypair(
        CurveType::P384,
        Zeroizing::new(format!("{}{}", LAZA_KEY_PREFIX, *raw_private_key)),
        public_key_hex,
    ))
}

pub(crate) fn generate_p521_keypair() -> Result<KeyPair, KeyError> {
    // 66-byte scalars span 528 bits; masking the top byte to a single
    // bit keeps candidates in [0, 2^521), where they are valid scalars
    // with overwhelming probability (the P-521 order is within ~2^-485
    // of 2^521). Loop is a belt-and-braces bound for the residual cases.
    let mut secret_key = None;
    for _ in 0..128 {
        let mut seed = [0u8; 66];
        fill_random_seed(&mut seed)?;
        seed[0] &= 0x01;
        match P521SecretKey::from_slice(&seed) {
            Ok(sk) => {
                secret_key = Some(sk);
                seed.zeroize();
                break;
            }
            Err(_) => {
                seed.zeroize();
                continue;
            }
        }
    }
    let secret_key =
        secret_key.ok_or_else(|| KeyError::GenerationFailed("Invalid P521 seed".to_string()))?;

    let signing_key = P521SigningKey::from(&secret_key);
    let public_key = P521VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let mut secret_bytes = secret_key.to_bytes();
    let raw_private_key = secure_hex_encode(&secret_bytes);

    secret_bytes.as_mut_slice().zeroize();
    let mut secret_bytes_mut = secret_bytes.to_vec();
    secret_bytes_mut.zeroize();

    Ok(classical_keypair(
        CurveType::P521,
        Zeroizing::new(format!("{}{}", LAZA_KEY_PREFIX, *raw_private_key)),
        public_key_hex,
    ))
}

pub fn generate_ed25519_keypair() -> Result<KeyPair, KeyError> {
    let mut seed = [0u8; 32];
    fill_random_seed(&mut seed)?;

    if seed.iter().all(|&b| b == 0) {
        return Err(KeyError::GenerationFailed("Insufficient entropy from RNG".to_string()));
    }

    let signing_key = Ed25519SigningKey::from_bytes(&seed);
    let verifying_key = Ed25519VerifyingKey::from(&signing_key);
    if verifying_key.is_weak() {
        seed.zeroize();
        return Err(KeyError::GenerationFailed("Weak Ed25519 public key".to_string()));
    }
    let mut private_key_bytes = signing_key.to_bytes();
    let raw_private_key = secure_hex_encode(&private_key_bytes);
    let public_key_hex = hex::encode(verifying_key.to_bytes());

    seed.zeroize();
    private_key_bytes.zeroize();
    let mut private_key_bytes_mut = private_key_bytes.to_vec();
    private_key_bytes_mut.zeroize();

    Ok(classical_keypair(
        CurveType::Ed25519,
        Zeroizing::new(format!("{}{}", LAZA_KEY_PREFIX, *raw_private_key)),
        public_key_hex,
    ))
}
