// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Cryptographic key generation and management
//!
//! This module handles key generation for multiple curve types (K256/secp256k1,
//! P256/secp256r1, Ed25519) and Post-Quantum Cryptography (Dilithium, SLH-DSA,
//! FN-DSA/FnDsa).
//!
//! **Quantum-Safe**: Includes NIST-standardized post-quantum algorithms.
//!
//! # ⚠️ Security Considerations
//!
//! ## Private Key Storage
//! - Private keys are stored in `Zeroizing<String>` which automatically clears memory on drop
//! - `Clone` is NOT implemented on `KeyPair` to prevent accidental key duplication
//! - Use `export_private_key_secure()` to explicitly handle private key export
//! - Private keys are **NOT serialized** by default; use `to_serializable_with_private_key()`
//!   only for encrypted storage scenarios
//!
//! ## Tagged Addresses
//! For enhanced security and reliability, use tagged addresses:
//! - Format: `\"CurveType:address\"` (e.g., `\"K256:0xabc...\"`)
//! - Prevents address ambiguity when multiple curves could apply
//! - Required for secure signature verification without timing leaks
//! - Use `tagged_address()` method to generate; use `parse_tagged_address()` to extract
//!
//! ## Hybrid Keys
//! Hybrid keys (e.g., Ed25519+Dilithium3) combine classical and post-quantum algorithms:
//! - Format: `\"CurveType:classical_pub:pqc_pub\"`
//! - Private key format: `\"lazamacrohybrid<classical_hex>:<pqc_secret_hex>:<pqc_pub_hex>\"`
//! - Both classical and PQC signatures required for full verification
//! - Use for transition period during quantum computing threat emergence
//!
//! ## Post-Quantum Cryptography Providers
//! PQC keys use explicit provider prefixes (`lazamacromldsa`, `lazamacroslh`) so provider
//! metadata is not lost during signing.
//! - Monitor security advisories regularly
//! - Dilithium3 / ML-DSA-65 (NIST Level 3) is recommended for most use cases
//!
//! ## Mnemonic Derivation
//! All curves — classical, post-quantum, and hybrid — support deterministic
//! derivation from a BIP39 mnemonic via [`keypair_from_mnemonic`] (which uses
//! `bip39::Mnemonic`), or directly from 64 bytes of seed material via
//! [`keypair_from_seed`].
//!
//! - Every curve derives a domain-separated sub-seed with
//!   `SHAKE256("Laza-Mnemonic" || 0x00 || label || 0x00 || bip39_seed)`.
//!   No v1 domain, raw BIP39 bytes, or legacy BIP32 scalar is reused.
//! - The classical half of a hybrid key uses the same label as the standalone
//!   classical key, so both reproduce identically from one mnemonic while the
//!   PQC half stays independent. Changing a derivation domain is a coordinated
//!   wallet/address upgrade, not a silent refactor.
//! - Stored PQC secrets use the exact same format as randomly generated keys,
//!   so import, validation, signing, and verification paths work unchanged.

use thiserror::Error;

mod classical;
mod curve_type;
mod dispatch;
mod format;
mod hybrid;
mod kem;
mod keypair;
mod metadata;
mod mnemonic;
mod pqc;

pub use classical::generate_ed25519_keypair;
pub use curve_type::CurveType;
pub use dispatch::{
    ImportedWallet, generate_keypair, generate_mnemonic, import_from_private_key,
    import_from_seed_phrase, keypair_from_mnemonic, keypair_from_private_key, keypair_from_seed,
};
pub use format::{
    LAZA_KEY_PREFIX, LAZAFN_DSA_PREFIX, LAZAHYBRID_PREFIX, LAZAMLDSA_PREFIX, LAZAMLKEM_PREFIX,
    LAZAPQC_PREFIX, LAZASLHDSA_PREFIX, extract_raw_key, format_private_key,
};
pub(super) use format::{
    constant_time_starts_with, secure_hex_encode, skip_uncompressed_point_prefix,
};
pub use hybrid::{
    decapsulate_p384_mlkem1024, encapsulate_p384_mlkem1024,
    generate_hybrid_ed25519_dilithium3_keypair, generate_hybrid_k256_dilithium3_keypair,
    generate_p384_mlkem1024_keypair, keypair_from_p384_mlkem1024_private_key,
    keypair_from_p384_mlkem1024_seed,
};
pub use kem::{
    EncapsulationResult, KemKeyPair, MLKEM_PRIVATE_KEY_BYTES, MLKEM_SHARED_SECRET_BYTES,
    MLKEM512_CIPHERTEXT_BYTES, MLKEM512_PUBLIC_KEY_BYTES, MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_PRIVATE_KEY_BYTES, MLKEM768_PUBLIC_KEY_BYTES, MLKEM768_SHARED_SECRET_BYTES,
    MLKEM1024_CIPHERTEXT_BYTES, MLKEM1024_PUBLIC_KEY_BYTES, MlKemLevel, decapsulate,
    decapsulate_with_level, encapsulate, encapsulate_signed, encapsulate_with_level,
    generate_keypair as generate_mlkem_keypair, generate_keypair_with_level,
    keypair_from_seed as mlkem_keypair_from_seed, keypair_from_seed_with_level,
    verify_encapsulation,
};
pub use keypair::KeyPair;
pub use metadata::{AlgorithmFamily, AlgorithmMetadata, UsageProfile};

/// Key generation errors
#[derive(Error, Debug)]
pub enum KeyError {
    #[error("Invalid private key format")]
    InvalidPrivateKey,

    #[error("Invalid public key format")]
    InvalidPublicKey,

    #[error("Invalid mnemonic phrase: {0}")]
    InvalidMnemonic(String),

    #[error("Key generation failed: {0}")]
    GenerationFailed(String),
}
