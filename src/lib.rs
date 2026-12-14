// Copyright (c) KanariNetwork, Inc.
// SPDX-License-Identifier: Apache-2.0

//! mika-crypto: cryptographic primitives split out of `kanari-crypto`.
//!
//! Contains the hash functions (`hashs`), key generation/formats (`keys`)
//! and signature schemes (`signatures`, classical + hybrid/PQC + zkLogin)
//! that formerly lived inside `kanari-crypto`. `kanari-crypto` re-exports
//! these modules for compatibility and keeps only product-level concerns
//! (keystore, wallet, backup, audit, encryption, HD wallet, rotation).

pub mod hashs;
pub mod keys;
pub mod signatures;

// Root re-exports used as `crate::{CurveType, SignatureError}` inside the
// moved modules (they previously resolved through kanari-crypto's root
// re-exports when all three modules lived in that crate).
pub use keys::{
    AlgorithmFamily, AlgorithmMetadata, CurveType, EncapsulationResult, KemKeyPair, KeyError,
    KeyPair, MlKemLevel, UsageProfile, decapsulate, decapsulate_with_level, encapsulate,
    encapsulate_signed, encapsulate_with_level, generate_hybrid_ed25519_dilithium3_keypair,
    generate_hybrid_k256_dilithium3_keypair, generate_keypair, generate_keypair_with_level,
    generate_mlkem_keypair, keypair_from_mnemonic, keypair_from_private_key, keypair_from_seed,
    keypair_from_seed_with_level, mlkem_keypair_from_seed, verify_encapsulation,
};
pub use signatures::{
    BatchVerificationItem, SignatureError, verify_batch_tagged, verify_batch_with_curve,
    verify_signature,
};

// Re-export hash functionality (mirrors kanari-crypto's root re-exports
// for the moved `hashs` module).
pub use hashs as hash;
pub use hashs::{
    HashAlgorithm, hash_data, hash_data_blake3, hash_data_blake3_array, hash_data_blake3_chunks,
    hash_data_blake3_chunks_array, hash_data_sha2_256, hash_data_sha2_256_chunks,
    hash_data_sha2_512, hash_data_sha2_512_chunks, hash_data_sha3_256_chunks, hash_data_sha3_512,
    hash_data_sha3_512_chunks, hash_data_shake256, hash_data_shake256_chunks,
    hash_data_shake256_custom, hash_data_shake256_custom_chunks, hash_data_with_algorithm,
    hash_data_with_algorithm_chunks,
};
