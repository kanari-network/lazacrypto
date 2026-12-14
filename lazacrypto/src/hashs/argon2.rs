// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Argon2 password hashing (memory-hard, quantum-resistant).
//!
//! This module is the single home for Argon2 usage in the crate: wallet
//! encryption (`encryption.rs`) and backup HMAC derivation (`backup.rs`)
//! derive raw keys through [`derive_key_argon2id`] with these profiles,
//! and PHC password hashing below uses the same production profile.

use argon2::{
    Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version,
    password_hash::phc::PasswordHash,
};
use zeroize::Zeroizing;

/// Production Argon2id profile shared by wallet encryption, backup HMAC
/// derivation, and password hashing (46 MiB, t=3, p=4, 32-byte output).
pub fn production_params() -> Result<Params, argon2::Error> {
    Params::new(47104, 3, 4, Some(32))
}

/// Parameters per encrypted-data version (v2+ only).
pub fn argon2_params_for_version(version: u32) -> Result<Params, argon2::Error> {
    if version < 2 {
        return Err(argon2::Error::VersionInvalid);
    }
    production_params()
}

/// Derive a 32-byte key with Argon2id from `password` and `salt`.
pub fn derive_key_argon2id(
    password: &[u8],
    salt: &[u8],
    params: Params,
) -> Result<Zeroizing<Vec<u8>>, argon2::Error> {
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = vec![0u8; 32];
    argon2.hash_password_into(password, salt, &mut output)?;
    Ok(Zeroizing::new(output))
}

/// Hash a password with Argon2id (production params).
///
/// Returns an error instead of panicking: a hashing failure is
/// catastrophic (broken params/RNG) and must never be turned into a
/// stored credential or a process abort.
pub fn hash_password(password: &[u8]) -> Result<String, argon2::password_hash::Error> {
    let params = production_params().map_err(|_| argon2::password_hash::Error::ParamsInvalid)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2.hash_password(password).map(|h| h.to_string())
}

/// Verify a password against an Argon2 hash.
pub fn verify_password(password: &[u8], hash: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default().verify_password(password, &parsed).is_ok()
}
