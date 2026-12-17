// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! The `CurveType` enumeration: every supported algorithm, its
//! canonical spellings (`Display`/`FromStr`), and classification
//! helpers. Split out of `keys.rs` so the enum and its conversions
//! live apart from key generation/import dispatch.

use std::fmt;

use super::KeyError;

/// Supported cryptographic algorithms (Classical + Post-Quantum)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, Default)]
pub enum CurveType {
    // Classical Elliptic Curve Cryptography (ECC)
    /// Secp256k1 curve (used by Bitcoin and Ethereum)
    #[default]
    K256,

    /// Secp256r1 curve (NIST P-256)
    P256,

    /// Secp384r1 curve (NIST P-384)
    P384,

    /// Secp521r1 curve (NIST P-521)
    P521,

    /// Ed25519 curve (modern, fast signature scheme)
    Ed25519,

    // Post-Quantum Cryptography (PQC) - NIST Standards
    /// Dilithium2 - Fast, ~2.5KB signatures, NIST Level 2 security
    Dilithium2,

    /// Dilithium3 - Balanced, ~4KB signatures, NIST Level 3 security (Recommended)
    Dilithium3,

    /// Dilithium5 - Maximum security, ~5KB signatures, NIST Level 5 security
    Dilithium5,

    /// SPHINCS+ SHA256-256f-robust - Hash-based, ~50KB signatures, ultra-secure
    SphincsPlusSha256Robust,

    /// FN-DSA-512 / FnDsa-512 - compact lattice signatures, NIST Level 1
    FnDsa512,

    /// FN-DSA-1024 / FnDsa-1024 - compact lattice signatures, NIST Level 5
    FnDsa1024,

    /// ML-KEM-512 - FIPS 203 key encapsulation, NIST Level 1. KEM key,
    /// NOT a signing key (see `MlKem768`).
    MlKem512,

    /// ML-KEM-768 - FIPS 203 key encapsulation, NIST Level 3. This is a
    /// KEM key, NOT a signing key: it establishes shared secrets
    /// (`crate::keys::pqc::kem`) but cannot sign, so `sign_message` always rejects
    /// it. Use it via `generate_keypair`/`keypair_from_private_key` like
    /// the other PQC keys (same `lazamacromlkem` seed:pubkey format), and pair
    /// it with an ML-DSA signature key (`crate::keys::pqc::kem::encapsulate_signed`)
    /// when authentication is needed.
    MlKem768,

    /// ML-KEM-1024 - FIPS 203 key encapsulation, NIST Level 5. KEM key,
    /// NOT a signing key (see `MlKem768`).
    MlKem1024,

    // Hybrid Schemes (Classical + PQC for transition period)
    /// Ed25519 + Dilithium3 hybrid (Best of both worlds)
    Ed25519Dilithium3,

    /// K256 + Dilithium3 hybrid (Bitcoin/Ethereum compatible + quantum-safe)
    K256Dilithium3,

    /// P-384 ECDH + ML-KEM-1024 hybrid KEM (classical + post-quantum key
    /// establishment). NOT a signing key.
    P384MlKem1024,

    /// zkLogin session identity (Google OIDC + ephemeral key). This is NOT
    /// a signing curve: there is no private key material to generate, and
    /// `sign_message` always rejects it. It exists so tagged addresses
    /// (`ZkLogin:0x...`) route to bundle verification in
    /// `verify_signature_with_curve`.
    ZkLogin,
}

impl fmt::Display for CurveType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CurveType::K256 => write!(f, "K256"),
            CurveType::P256 => write!(f, "P256"),
            CurveType::P384 => write!(f, "P384"),
            CurveType::P521 => write!(f, "P521"),
            CurveType::Ed25519 => write!(f, "Ed25519"),
            CurveType::Dilithium2 => write!(f, "Dilithium2"),
            CurveType::Dilithium3 => write!(f, "Dilithium3"),
            CurveType::Dilithium5 => write!(f, "Dilithium5"),
            CurveType::SphincsPlusSha256Robust => write!(f, "SphincsPlusSha256Robust"),
            // Serialized curve names stay "Falcon512"/"Falcon1024" for
            // wallet/tagged-address compatibility; parsers also accept
            // the FnDsa spellings below.
            CurveType::FnDsa512 => write!(f, "Falcon512"),
            CurveType::FnDsa1024 => write!(f, "Falcon1024"),
            CurveType::MlKem512 => write!(f, "MlKem512"),
            CurveType::MlKem768 => write!(f, "MlKem768"),
            CurveType::MlKem1024 => write!(f, "MlKem1024"),
            CurveType::Ed25519Dilithium3 => write!(f, "Ed25519Dilithium3"),
            CurveType::K256Dilithium3 => write!(f, "K256Dilithium3"),
            CurveType::P384MlKem1024 => write!(f, "P384r1MLKEM1024"),
            CurveType::ZkLogin => write!(f, "ZkLogin"),
        }
    }
}

impl std::str::FromStr for CurveType {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "K256" => Ok(CurveType::K256),
            "P256" => Ok(CurveType::P256),
            "P384" => Ok(CurveType::P384),
            "P521" => Ok(CurveType::P521),
            "Ed25519" => Ok(CurveType::Ed25519),
            "Dilithium2" => Ok(CurveType::Dilithium2),
            "Dilithium3" => Ok(CurveType::Dilithium3),
            "Dilithium5" => Ok(CurveType::Dilithium5),
            "SphincsPlusSha256Robust" => Ok(CurveType::SphincsPlusSha256Robust),
            "Falcon512" | "FnDsa512" | "FN-DSA-512" => Ok(CurveType::FnDsa512),
            "Falcon1024" | "FnDsa1024" | "FN-DSA-1024" => Ok(CurveType::FnDsa1024),
            "MlKem512" | "ML-KEM-512" => Ok(CurveType::MlKem512),
            "MlKem768" | "ML-KEM-768" => Ok(CurveType::MlKem768),
            "MlKem1024" | "ML-KEM-1024" => Ok(CurveType::MlKem1024),
            "Ed25519Dilithium3" => Ok(CurveType::Ed25519Dilithium3),
            "K256Dilithium3" => Ok(CurveType::K256Dilithium3),
            "P384r1MLKEM1024" | "P384MlKem1024" | "P-384-ML-KEM-1024" => {
                Ok(CurveType::P384MlKem1024)
            }
            "ZkLogin" => Ok(CurveType::ZkLogin),
            _ => Err(KeyError::InvalidPublicKey),
        }
    }
}

impl CurveType {
    /// Returns true if this is a post-quantum algorithm
    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            CurveType::Dilithium2
                | CurveType::Dilithium3
                | CurveType::Dilithium5
                | CurveType::SphincsPlusSha256Robust
                | CurveType::FnDsa512
                | CurveType::FnDsa1024
                | CurveType::MlKem512
                | CurveType::MlKem768
                | CurveType::MlKem1024
                | CurveType::Ed25519Dilithium3
                | CurveType::K256Dilithium3
                | CurveType::P384MlKem1024
        )
    }

    /// Returns true if this is a hybrid scheme
    pub fn is_hybrid(&self) -> bool {
        matches!(
            self,
            CurveType::Ed25519Dilithium3 | CurveType::K256Dilithium3 | CurveType::P384MlKem1024
        )
    }

    /// Get security level (1-5, where 5 is highest)
    pub fn security_level(&self) -> u8 {
        match self {
            CurveType::K256 | CurveType::P256 => 3,
            CurveType::P384 => 4,
            CurveType::P521 => 5,
            CurveType::Ed25519 => 3,
            CurveType::Dilithium2 => 4,
            CurveType::Dilithium3 => 5,
            CurveType::Dilithium5 => 5,
            CurveType::SphincsPlusSha256Robust => 5,
            CurveType::FnDsa512 => 1,
            CurveType::FnDsa1024 => 5,
            // FIPS 203 ML-KEM parameter sets are NIST categories 1/3/5.
            CurveType::MlKem512 => 1,
            CurveType::MlKem768 => 3,
            CurveType::MlKem1024 => 5,
            CurveType::Ed25519Dilithium3 => 5,
            CurveType::K256Dilithium3 => 5,
            CurveType::P384MlKem1024 => 5,
            // Session identity, not a hardness level; rank with the top tier
            // so policy gates never silently downgrade it.
            CurveType::ZkLogin => 5,
        }
    }
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`.
/// Bounded ASCII inputs prove `CurveType::from_str` accepts exactly
/// the canonical spellings (incl. Falcon/FnDsa and ML-KEM aliases)
/// and nothing else — tagged-address parsing depends on this being
/// strict. ASCII-only modeling by construction (see the
/// `keys::format` harness rationale): the loop below is indexed with
/// concrete bounds, avoiding std iterator/Pattern machinery.
#[cfg(kani)]
#[allow(unsafe_code)] // harness-only: ASCII-assumed from_utf8_unchecked
mod kani_proofs {
    use std::str::FromStr;

    use super::CurveType;

    const KNOWN_SPELLINGS: [&str; 27] = [
        "K256",
        "P256",
        "P384",
        "P521",
        "Ed25519",
        "Dilithium2",
        "Dilithium3",
        "Dilithium5",
        "SphincsPlusSha256Robust",
        "Falcon512",
        "FnDsa512",
        "FN-DSA-512",
        "Falcon1024",
        "FnDsa1024",
        "FN-DSA-1024",
        "MlKem512",
        "ML-KEM-512",
        "MlKem768",
        "ML-KEM-768",
        "MlKem1024",
        "ML-KEM-1024",
        "Ed25519Dilithium3",
        "K256Dilithium3",
        "P384r1MLKEM1024",
        "P384MlKem1024",
        "P-384-ML-KEM-1024",
        "ZkLogin",
    ];

    #[kani::proof]
    #[kani::unwind(32)]
    fn curve_type_from_str_only_known_spellings() {
        let mut bytes = [0u8; 24];
        for i in 0..24 {
            bytes[i] = kani::any::<u8>() % 128;
        }
        let len: usize = kani::any();
        kani::assume(len <= 24);
        // SAFETY: every byte in the slice is < 128 by construction,
        // hence the slice is valid UTF-8.
        let input = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
        if CurveType::from_str(input).is_ok() {
            let mut found = false;
            for idx in 0..KNOWN_SPELLINGS.len() {
                if input == KNOWN_SPELLINGS[idx] {
                    found = true;
                }
            }
            assert!(found);
        }
    }
}
