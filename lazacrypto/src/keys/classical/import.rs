// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Classical keypair construction from existing material: mnemonic, raw seed bytes, and formatted private keys.

use bip39::{Language, Mnemonic};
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

use crate::keys::{CurveType, KeyError, KeyPair, format_private_key};

use super::super::{secure_hex_encode, skip_uncompressed_point_prefix};
use super::{classical_keypair, formatted_private_key};

pub(crate) fn keypair_from_mnemonic(
    phrase: &str,
    curve_type: CurveType,
) -> Result<KeyPair, KeyError> {
    if phrase.trim().is_empty() {
        return Err(KeyError::InvalidMnemonic("Empty mnemonic phrase".to_string()));
    }

    let mnemonic = Mnemonic::parse_in(Language::English, phrase)
        .map_err(|e| KeyError::InvalidMnemonic(e.to_string()))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    crate::keys::keypair_from_seed(seed.as_ref(), curve_type)
}

pub(crate) fn keypair_from_k256_private_key(
    private_key: &str,
    raw_private_key: &str,
) -> Result<KeyPair, KeyError> {
    keypair_from_raw_with_format(raw_private_key, Some(private_key), keypair_from_k256_raw)
}

pub(crate) fn keypair_from_p256_private_key(
    private_key: &str,
    raw_private_key: &str,
) -> Result<KeyPair, KeyError> {
    keypair_from_raw_with_format(raw_private_key, Some(private_key), keypair_from_p256_raw)
}

pub(crate) fn keypair_from_p384_private_key(
    private_key: &str,
    raw_private_key: &str,
) -> Result<KeyPair, KeyError> {
    keypair_from_raw_with_format(raw_private_key, Some(private_key), keypair_from_p384_raw)
}

pub(crate) fn keypair_from_p521_private_key(
    private_key: &str,
    raw_private_key: &str,
) -> Result<KeyPair, KeyError> {
    keypair_from_raw_with_format(raw_private_key, Some(private_key), keypair_from_p521_raw)
}

pub(crate) fn keypair_from_ed25519_private_key(
    private_key: &str,
    raw_private_key: &str,
) -> Result<KeyPair, KeyError> {
    keypair_from_raw_with_format(raw_private_key, Some(private_key), keypair_from_ed25519_raw)
}

pub(crate) fn keypair_from_k256_raw(
    raw_private_key: &[u8],
    canonical_only: bool,
) -> Result<KeyPair, KeyError> {
    let secret_key =
        K256SecretKey::from_slice(raw_private_key).map_err(|_| KeyError::InvalidPrivateKey)?;
    let signing_key = K256SigningKey::from(secret_key);
    let public_key = K256PublicKey::from(K256VerifyingKey::from(&signing_key));
    let encoded_point = public_key.to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(encoded_point.as_bytes()));
    let private_key_hex = secure_hex_encode(&signing_key.to_bytes());
    let private_key = format_private_key(&private_key_hex);

    Ok(classical_keypair(CurveType::K256, Zeroizing::new(private_key), public_key_hex)).map(
        |mut keypair| {
            if canonical_only {
                keypair.private_key = Zeroizing::new(format_private_key(&private_key_hex));
            }
            keypair
        },
    )
}

pub(crate) fn keypair_from_p256_raw(
    raw_private_key: &[u8],
    canonical_only: bool,
) -> Result<KeyPair, KeyError> {
    let secret_key =
        P256SecretKey::from_slice(raw_private_key).map_err(|_| KeyError::InvalidPrivateKey)?;
    let signing_key = SigningKey::from(secret_key);
    let public_key = VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let private_key_hex = secure_hex_encode(&signing_key.to_bytes());
    let private_key = format_private_key(&private_key_hex);

    Ok(classical_keypair(CurveType::P256, Zeroizing::new(private_key), public_key_hex)).map(
        |mut keypair| {
            if canonical_only {
                keypair.private_key = Zeroizing::new(format_private_key(&private_key_hex));
            }
            keypair
        },
    )
}

pub(crate) fn keypair_from_p384_raw(
    raw_private_key: &[u8],
    canonical_only: bool,
) -> Result<KeyPair, KeyError> {
    let secret_key =
        P384SecretKey::from_slice(raw_private_key).map_err(|_| KeyError::InvalidPrivateKey)?;
    let signing_key = P384SigningKey::from(secret_key);
    let public_key = P384VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let private_key_hex = secure_hex_encode(&signing_key.to_bytes());
    let private_key = format_private_key(&private_key_hex);

    Ok(classical_keypair(CurveType::P384, Zeroizing::new(private_key), public_key_hex)).map(
        |mut keypair| {
            if canonical_only {
                keypair.private_key = Zeroizing::new(format_private_key(&private_key_hex));
            }
            keypair
        },
    )
}

pub(crate) fn keypair_from_p521_raw(
    raw_private_key: &[u8],
    canonical_only: bool,
) -> Result<KeyPair, KeyError> {
    let secret_key =
        P521SecretKey::from_slice(raw_private_key).map_err(|_| KeyError::InvalidPrivateKey)?;
    let signing_key = P521SigningKey::from(secret_key);
    let public_key = P521VerifyingKey::from(&signing_key).to_sec1_point(false);
    let public_key_hex = hex::encode(skip_uncompressed_point_prefix(public_key.as_bytes()));
    let private_key_hex = secure_hex_encode(&signing_key.to_bytes());
    let private_key = format_private_key(&private_key_hex);

    Ok(classical_keypair(CurveType::P521, Zeroizing::new(private_key), public_key_hex)).map(
        |mut keypair| {
            if canonical_only {
                keypair.private_key = Zeroizing::new(format_private_key(&private_key_hex));
            }
            keypair
        },
    )
}

pub(crate) fn keypair_from_ed25519_raw(
    raw_private_key: &[u8],
    canonical_only: bool,
) -> Result<KeyPair, KeyError> {
    if raw_private_key.len() != 32 {
        return Err(KeyError::InvalidPrivateKey);
    }

    let mut key_array = [0u8; 32];
    key_array.copy_from_slice(raw_private_key);
    let signing_key = Ed25519SigningKey::from_bytes(&key_array);
    key_array.zeroize();

    let verifying_key = Ed25519VerifyingKey::from(&signing_key);
    if verifying_key.is_weak() {
        key_array.zeroize();
        return Err(KeyError::InvalidPrivateKey);
    }
    let public_key_hex = hex::encode(verifying_key.to_bytes());
    let private_key_hex = secure_hex_encode(&signing_key.to_bytes());
    let private_key = format_private_key(&private_key_hex);

    Ok(classical_keypair(CurveType::Ed25519, Zeroizing::new(private_key), public_key_hex)).map(
        |mut keypair| {
            if canonical_only {
                keypair.private_key = Zeroizing::new(format_private_key(&private_key_hex));
            }
            keypair
        },
    )
}

/// Shared hex-decode + build + format-preservation wrapper for the
/// classical `keypair_from_*_private_key` entry points (previously
/// five verbatim copies differing only in the builder function).
fn keypair_from_raw_with_format(
    raw_private_key: &str,
    original_private_key: Option<&str>,
    build: fn(&[u8], bool) -> Result<KeyPair, KeyError>,
) -> Result<KeyPair, KeyError> {
    let mut private_key_bytes =
        hex::decode(raw_private_key).map_err(|_| KeyError::InvalidPrivateKey)?;
    let mut keypair = build(&private_key_bytes, false)?;
    private_key_bytes.zeroize();
    keypair.private_key = formatted_private_key(original_private_key, raw_private_key);
    Ok(keypair)
}
