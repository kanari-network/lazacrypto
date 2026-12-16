// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

pub mod argon2;
pub mod blake2;
pub mod blake3;
pub mod hmac;
pub mod keccak;
pub mod ripemd;
pub mod sha2;
pub mod sha3;
pub mod shake128;
pub mod shake256;

pub use argon2::{hash_password, verify_password};
pub use blake2::{
    hash_data_blake2b, hash_data_blake2b_chunks, hash_data_blake2s, hash_data_blake2s_chunks,
};
pub use blake3::{
    hash_data_blake3, hash_data_blake3_array, hash_data_blake3_chunks,
    hash_data_blake3_chunks_array, hash_data_blake3_derive_key, hash_data_blake3_keyed,
    hash_data_blake3_keyed_chunks, hash_data_blake3_xof, hash_data_blake3_xof_chunks,
};
pub use hmac::{
    HmacError, hkdf, hkdf_expand, hkdf_extract, hmac_sha2_224, hmac_sha2_256, hmac_sha2_384,
    hmac_sha2_512, hmac_sha2_512_224, hmac_sha2_512_256, hmac_sha3_256, hmac_sha3_512,
    hmac_with_algorithm,
};
pub use keccak::{
    hash_data_keccak256, hash_data_keccak256_chunks, hash_data_keccak384,
    hash_data_keccak384_chunks, hash_data_keccak512, hash_data_keccak512_chunks,
};
pub use ripemd::{hash_data_ripemd160, hash_data_ripemd160_chunks};
pub use sha2::{
    hash_data_sha2_224, hash_data_sha2_224_chunks, hash_data_sha2_256, hash_data_sha2_256_chunks,
    hash_data_sha2_512, hash_data_sha2_512_224, hash_data_sha2_512_224_chunks,
    hash_data_sha2_512_256, hash_data_sha2_512_256_chunks, hash_data_sha2_512_chunks,
    hash_data_sha384, hash_data_sha384_chunks,
};
pub use sha3::{
    hash_data_sha3_256, hash_data_sha3_256_chunks, hash_data_sha3_512, hash_data_sha3_512_chunks,
};
pub use shake128::{
    hash_data_shake128, hash_data_shake128_chunks, hash_data_shake128_custom,
    hash_data_shake128_custom_chunks,
};
pub use shake256::{
    hash_data_shake256, hash_data_shake256_chunks, hash_data_shake256_custom,
    hash_data_shake256_custom_chunks,
};

/// Hash algorithm options (including quantum-resistant)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashAlgorithm {
    /// SHA2-224 algorithm
    Sha2_224,
    /// SHA2-256 algorithm (widely compatible classical hash)
    Sha2_256,
    /// SHA2-384 algorithm (quantum-resistant, 192-bit security)
    Sha2_384,
    /// SHA2-512 algorithm
    Sha2_512,
    /// SHA2-512/224 algorithm
    Sha2_512_224,
    /// SHA2-512/256 algorithm
    Sha2_512_256,
    /// SHA3-256 algorithm (default, quantum-resistant)
    #[default]
    Sha3_256,
    /// SHA3-512 algorithm (higher security, quantum-resistant)
    Sha3_512,
    /// Keccak-256 (Ethereum hash, quantum-resistant)
    Keccak256,
    /// Keccak-384
    Keccak384,
    /// Keccak-512
    Keccak512,
    /// BLAKE2b algorithm (512-bit, quantum-resistant)
    Blake2b,
    /// BLAKE2s algorithm (256-bit, quantum-resistant)
    Blake2s,
    /// BLAKE3 algorithm (faster, equally secure)
    Blake3,
    /// RIPEMD-160 (160-bit)
    Ripemd160,
    /// SHAKE128 (extendable output, quantum-resistant)
    Shake128,
    /// SHAKE256 (extendable output, quantum-resistant)
    Shake256,
}

impl std::str::FromStr for HashAlgorithm {
    type Err = String;

    /// Parse by CLI-style name (`sha2-256`, `sha3-512`, `keccak256`,
    /// `blake2b`, `blake3`, `ripemd160`, `shake128`, `shake256`, …),
    /// case-insensitive. Single source for the name mapping the
    /// CLI/WASM frontends previously duplicated.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // `eq_ignore_ascii_case` avoids allocating a lowercased String
        // and avoids pulling Unicode case tables into Kani/CBMC symbolic
        // execution (the previous to_ascii_lowercase + format! path made
        // the hash-name harness hang in symex for >8 min in CI).
        Ok(if s.eq_ignore_ascii_case("sha2-224") {
            HashAlgorithm::Sha2_224
        } else if s.eq_ignore_ascii_case("sha2-256") {
            HashAlgorithm::Sha2_256
        } else if s.eq_ignore_ascii_case("sha2-384") {
            HashAlgorithm::Sha2_384
        } else if s.eq_ignore_ascii_case("sha2-512") {
            HashAlgorithm::Sha2_512
        } else if s.eq_ignore_ascii_case("sha2-512/224") {
            HashAlgorithm::Sha2_512_224
        } else if s.eq_ignore_ascii_case("sha2-512/256") {
            HashAlgorithm::Sha2_512_256
        } else if s.eq_ignore_ascii_case("sha3-256") {
            HashAlgorithm::Sha3_256
        } else if s.eq_ignore_ascii_case("sha3-512") {
            HashAlgorithm::Sha3_512
        } else if s.eq_ignore_ascii_case("keccak256") {
            HashAlgorithm::Keccak256
        } else if s.eq_ignore_ascii_case("keccak384") {
            HashAlgorithm::Keccak384
        } else if s.eq_ignore_ascii_case("keccak512") {
            HashAlgorithm::Keccak512
        } else if s.eq_ignore_ascii_case("blake2b") {
            HashAlgorithm::Blake2b
        } else if s.eq_ignore_ascii_case("blake2s") {
            HashAlgorithm::Blake2s
        } else if s.eq_ignore_ascii_case("blake3") {
            HashAlgorithm::Blake3
        } else if s.eq_ignore_ascii_case("ripemd160") {
            HashAlgorithm::Ripemd160
        } else if s.eq_ignore_ascii_case("shake128") {
            HashAlgorithm::Shake128
        } else if s.eq_ignore_ascii_case("shake256") {
            HashAlgorithm::Shake256
        } else {
            return Err({
                let mut msg = String::from("unknown hash algorithm '");
                msg.push_str(s);
                msg.push('\'');
                msg
            });
        })
    }
}

/// Cryptographic hash using SHA3-256 (default)
#[must_use]
pub fn hash_data(data: &[u8]) -> Vec<u8> {
    hash_data_sha3_256_chunks(&[data])
}

/// Cryptographic hash using the specified algorithm
#[must_use]
pub fn hash_data_with_algorithm(data: &[u8], algorithm: HashAlgorithm) -> Vec<u8> {
    hash_data_with_algorithm_chunks(&[data], algorithm)
}

/// Cryptographic hash over multiple input chunks using the specified algorithm.
#[must_use]
pub fn hash_data_with_algorithm_chunks(chunks: &[&[u8]], algorithm: HashAlgorithm) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha2_224 => hash_data_sha2_224_chunks(chunks),
        HashAlgorithm::Sha2_256 => hash_data_sha2_256_chunks(chunks),
        HashAlgorithm::Sha2_384 => hash_data_sha384_chunks(chunks),
        HashAlgorithm::Sha2_512 => hash_data_sha2_512_chunks(chunks),
        HashAlgorithm::Sha2_512_224 => hash_data_sha2_512_224_chunks(chunks),
        HashAlgorithm::Sha2_512_256 => hash_data_sha2_512_256_chunks(chunks),
        HashAlgorithm::Sha3_256 => hash_data_sha3_256_chunks(chunks),
        HashAlgorithm::Sha3_512 => hash_data_sha3_512_chunks(chunks),
        HashAlgorithm::Blake2b => hash_data_blake2b_chunks(chunks),
        HashAlgorithm::Blake2s => hash_data_blake2s_chunks(chunks),
        HashAlgorithm::Blake3 => hash_data_blake3_chunks(chunks),
        HashAlgorithm::Keccak256 => hash_data_keccak256_chunks(chunks),
        HashAlgorithm::Keccak384 => hash_data_keccak384_chunks(chunks),
        HashAlgorithm::Keccak512 => hash_data_keccak512_chunks(chunks),
        HashAlgorithm::Ripemd160 => hash_data_ripemd160_chunks(chunks),
        HashAlgorithm::Shake128 => hash_data_shake128_chunks(chunks),
        HashAlgorithm::Shake256 => hash_data_shake256_chunks(chunks),
    }
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`.
/// Bounded ASCII inputs prove `HashAlgorithm::from_str` rejects every
/// string outside the canonical CLI/WASM algorithm names (case-insensitive
/// comparison). Acceptance of the known names/case forms is covered by
/// unit tests. ASCII-only modeling by construction with indexed loops
/// (see the `keys::format` harness rationale).
#[cfg(kani)]
#[allow(unsafe_code)] // harness-only: ASCII-assumed from_utf8_unchecked
mod kani_proofs {
    use std::str::FromStr;

    use super::HashAlgorithm;

    const KNOWN_NAMES: [&str; 17] = [
        "sha2-224",
        "sha2-256",
        "sha2-384",
        "sha2-512",
        "sha2-512/224",
        "sha2-512/256",
        "sha3-256",
        "sha3-512",
        "keccak256",
        "keccak384",
        "keccak512",
        "blake2b",
        "blake2s",
        "blake3",
        "ripemd160",
        "shake128",
        "shake256",
    ];

    fn eq_ignore_ascii_case_bytes(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0usize;
        while i < a.len() {
            if !a[i].eq_ignore_ascii_case(&b[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    #[kani::proof]
    #[kani::unwind(32)]
    fn hash_algorithm_from_str_only_known_names() {
        // Symbolic bounded ASCII input (same shape as the verified
        // CurveType harness): proves "accepted => matches a known name
        // case-insensitively" — the rejection-of-unknown direction.
        // Concrete acceptance of each name/case is covered by unit
        // tests. from_str is allocation/format-free so symex stays
        // small (the earlier to_ascii_lowercase+format! version hung).
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = kani::any::<u8>() % 128;
        }
        let len: usize = kani::any();
        kani::assume(len <= 16);
        // SAFETY: every byte in the slice is < 128 by construction,
        // hence the slice is valid UTF-8.
        let input = unsafe { core::str::from_utf8_unchecked(&bytes[..len]) };
        if HashAlgorithm::from_str(input).is_ok() {
            let mut found = false;
            for idx in 0..KNOWN_NAMES.len() {
                if eq_ignore_ascii_case_bytes(input.as_bytes(), KNOWN_NAMES[idx].as_bytes()) {
                    found = true;
                }
            }
            assert!(found);
        }
    }
}
