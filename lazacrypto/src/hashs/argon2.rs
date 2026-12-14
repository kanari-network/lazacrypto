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

/// Caps for PHC parameters accepted by [`verify_password`]: generous
/// multiples of the production profile (46 MiB, t=3, p=4) that still
/// bound the memory/time a crafted hash string can force us to spend.
const MAX_VERIFY_M_COST_KIB: u32 = 256 * 1024;
const MAX_VERIFY_T_COST: u32 = 12;
const MAX_VERIFY_P_COST: u32 = 16;

/// Check the `m`/`t`/`p` parameters embedded in a PHC string
/// (`$argon2id$v=19$m=…,t=…,p=…$…`) against the caps above. Anything
/// unparsable or out of bounds fails closed.
fn phc_params_within_caps(hash: &str) -> bool {
    let Some(params) = hash.split('$').nth(3) else {
        return false;
    };
    let (mut m, mut t, mut p) = (0u32, 0u32, 0u32);
    let (mut seen_m, mut seen_t, mut seen_p) = (false, false, false);
    for kv in params.split(',') {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let Ok(n) = v.parse::<u32>() else {
            continue;
        };
        match k {
            "m" => {
                m = n;
                seen_m = true;
            }
            "t" => {
                t = n;
                seen_t = true;
            }
            "p" => {
                p = n;
                seen_p = true;
            }
            _ => {}
        }
    }
    seen_m
        && seen_t
        && seen_p
        && m <= MAX_VERIFY_M_COST_KIB
        && t <= MAX_VERIFY_T_COST
        && p <= MAX_VERIFY_P_COST
}

/// Verify a password against an Argon2 hash. The embedded PHC
/// parameters are capped (see `phc_params_within_caps`) so a crafted
/// hash string cannot force unbounded memory/time allocation.
pub fn verify_password(password: &[u8], hash: &str) -> bool {
    if !phc_params_within_caps(hash) {
        return false;
    }
    let parsed = match PasswordHash::new(hash) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default().verify_password(password, &parsed).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_password_roundtrip_and_param_caps() {
        let stored = hash_password(b"correct horse battery staple").unwrap();
        assert!(verify_password(b"correct horse battery staple", &stored));
        assert!(!verify_password(b"wrong", &stored));

        // Crafted PHC strings with absurd parameters fail closed
        // immediately instead of attempting huge allocations.
        let huge_m = stored.replacen("m=47104", "m=4294967295", 1);
        assert!(!verify_password(b"correct horse battery staple", &huge_m));
        let huge_t = stored.replacen("t=3", "t=999999", 1);
        assert!(!verify_password(b"correct horse battery staple", &huge_t));
        let huge_p = stored.replacen("p=4", "p=4294967295", 1);
        assert!(!verify_password(b"correct horse battery staple", &huge_p));
    }
}
