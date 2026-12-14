// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! lazacrypto-derive: domain-separated seed derivation from BIP39 seeds.
//!
//! Split out of `laza-crypto` (`src/keys/mnemonic.rs`) as a leaf crate:
//! it depends only on `shake`/`zeroize`, never on `laza-crypto`, so the
//! derivation logic can be reused (and audited) independently.
//!
//! Classical, post-quantum, and hybrid keys all derive domain-separated
//! sub-seeds with SHAKE256 (a NIST-approved XOF). Raw BIP39 seed material
//! and legacy BIP32 scalars are never reused as private keys:
//!
//! ```text
//! sub_seed = SHAKE256("Kanari-Mnemonic-v2" || 0x00 || label || 0x00 || bip39_seed)
//! ```
//!
//! `label` is the canonical curve/algorithm name. Hybrid classical halves
//! use the same label as standalone classical keys, while hybrid PQC
//! halves use a distinct `/PQC` label. There is no v1 derivation domain
//! left in production. Any future construction change must bump the
//! domain string so old and new derivations can never collide.
//!
//! Compatibility: the domain string below predates the `laza-crypto`
//! rename and is intentionally unchanged, so seeds derived before the
//! split still derive to identical keys.

use zeroize::Zeroizing;

/// Single domain separator for all mnemonic-to-key derivations.
///
/// Bump to `-v3` if the derivation construction ever changes.
pub const MNEMONIC_DOMAIN: &str = "Kanari-Mnemonic-v2";

/// SHAKE256 over multiple input chunks with custom output length.
/// Output is capped at 1 MiB to prevent OOM (mirrors `laza-crypto`'s
/// `hashs::hash_data_shake256_custom_chunks` byte-for-byte).
fn shake256_custom_chunks(chunks: &[&[u8]], output_len: usize) -> Vec<u8> {
    use shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };
    const MAX_SHAKE_OUTPUT: usize = 1024 * 1024; // 1MiB cap to prevent OOM
    let output_len = std::cmp::min(output_len, MAX_SHAKE_OUTPUT);
    let mut hasher = Shake256::default();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut reader = hasher.finalize_xof();
    let mut output = vec![0u8; output_len];
    reader.read(&mut output);
    output
}

/// Derive `out_len` bytes from a BIP39 seed under an explicit domain/label.
fn derive_domain_seed(bip39_seed: &[u8], label: &str, out_len: usize) -> Zeroizing<Vec<u8>> {
    let out = shake256_custom_chunks(
        &[MNEMONIC_DOMAIN.as_bytes(), &[0u8], label.as_bytes(), &[0u8], bip39_seed],
        out_len,
    );
    Zeroizing::new(out)
}

/// Derive deterministic seed material for any curve/algorithm.
pub fn derive_mnemonic_seed(bip39_seed: &[u8], label: &str, out_len: usize) -> Zeroizing<Vec<u8>> {
    derive_domain_seed(bip39_seed, label, out_len)
}

/// Derive a 32-byte classical curve seed, domain-separated per curve.
///
/// `label` is the canonical curve name (`K256`, `P256`, `Ed25519`), also used
/// for the classical half of hybrid keys so those match standalone keys.
pub fn derive_classical_seed(bip39_seed: &[u8], label: &str) -> Zeroizing<Vec<u8>> {
    derive_domain_seed(bip39_seed, label, 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference vectors computed independently with a standard SHAKE256
    // implementation (Python `hashlib.shake_256`) over
    // `MNEMONIC_DOMAIN || 0x00 || label || 0x00 || bip39_seed`.
    // These lock byte-compatibility with the pre-split implementation
    // that lived in `laza-crypto::keys::mnemonic`.
    const SEED: [u8; 64] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ];

    #[test]
    fn classical_seed_matches_reference_vector() {
        let expected: [u8; 32] = [
            0x15, 0xd5, 0x24, 0xdf, 0x8f, 0x39, 0x72, 0x16, 0x24, 0xb3, 0xf2, 0xa1, 0xd6, 0xb8,
            0x40, 0x7b, 0x20, 0x03, 0x0e, 0x79, 0xff, 0x62, 0x20, 0xe8, 0x38, 0x00, 0x0c, 0xd4,
            0xdb, 0x76, 0x70, 0x48,
        ];
        assert_eq!(&*derive_classical_seed(&SEED, "K256"), &expected);
    }

    #[test]
    fn mnemonic_seed_matches_reference_vector() {
        let expected: [u8; 32] = [
            0xb4, 0xb1, 0xc8, 0xef, 0x58, 0x07, 0xc7, 0xfc, 0x56, 0x10, 0x56, 0xba, 0x24, 0x1b,
            0x71, 0xcc, 0x5c, 0xdb, 0xb4, 0x42, 0xd5, 0x3c, 0x61, 0xab, 0x93, 0x56, 0xd0, 0x39,
            0x14, 0xb2, 0x10, 0x48,
        ];
        assert_eq!(&*derive_mnemonic_seed(&SEED, "ML-DSA-65", 32), &expected);
    }

    #[test]
    fn labels_are_domain_separated() {
        assert_ne!(*derive_classical_seed(&SEED, "K256"), *derive_classical_seed(&SEED, "P256"));
    }
}
