// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Coverage for public surfaces the older suites did not pin down:
//! `HashAlgorithm::from_str` (the single name mapping now shared by
//! CLI/WASM), SHAKE output-cap behavior, HMAC/HKDF dispatch over every
//! algorithm variant, `KeyPair` serialization privacy, and metadata
//! for the non-signature curves (ML-KEM, ZkLogin) outside `ALL`.

use std::str::FromStr;

use laza_crypto::hashs::{
    HashAlgorithm, HmacError, hash_data_shake128_custom, hash_data_shake256_custom,
    hash_data_shake256_custom_chunks, hash_data_with_algorithm, hkdf, hmac_with_algorithm,
};
use laza_crypto::keys::{AlgorithmFamily, CurveType, KeyPair, UsageProfile, generate_keypair};

const DIGEST_LENS: &[(HashAlgorithm, &str, usize)] = &[
    (HashAlgorithm::Sha2_224, "sha2-224", 28),
    (HashAlgorithm::Sha2_256, "sha2-256", 32),
    (HashAlgorithm::Sha2_384, "sha2-384", 48),
    (HashAlgorithm::Sha2_512, "sha2-512", 64),
    (HashAlgorithm::Sha2_512_224, "sha2-512/224", 28),
    (HashAlgorithm::Sha2_512_256, "sha2-512/256", 32),
    (HashAlgorithm::Sha3_256, "sha3-256", 32),
    (HashAlgorithm::Sha3_512, "sha3-512", 64),
    (HashAlgorithm::Keccak256, "keccak256", 32),
    (HashAlgorithm::Keccak384, "keccak384", 48),
    (HashAlgorithm::Keccak512, "keccak512", 64),
    (HashAlgorithm::Blake2b, "blake2b", 64),
    (HashAlgorithm::Blake2s, "blake2s", 32),
    (HashAlgorithm::Blake3, "blake3", 32),
    (HashAlgorithm::Ripemd160, "ripemd160", 20),
    (HashAlgorithm::Shake128, "shake128", 32),
    (HashAlgorithm::Shake256, "shake256", 32),
];

#[test]
fn hash_algorithm_from_str_covers_every_name_case_insensitively() {
    for (algo, name, _) in DIGEST_LENS {
        assert_eq!(HashAlgorithm::from_str(name).unwrap(), *algo, "{name}");
        assert_eq!(
            HashAlgorithm::from_str(&name.to_ascii_uppercase()).unwrap(),
            *algo,
            "uppercase {name}"
        );
    }
    for bad in ["", "md5", "sha2-999", "sha256", "blake2", "shake999"] {
        assert!(HashAlgorithm::from_str(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn hash_algorithm_from_str_agrees_with_dispatch_lengths() {
    for (algo, name, len) in DIGEST_LENS {
        let parsed = HashAlgorithm::from_str(name).unwrap();
        assert_eq!(hash_data_with_algorithm(b"abc", parsed).len(), *len, "{name}");
        assert_eq!(parsed, *algo);
    }
}

#[test]
fn shake_custom_output_is_capped_at_1mib_and_prefix_stable() {
    let capped256 = hash_data_shake256_custom(b"data", 2 * 1024 * 1024);
    assert_eq!(capped256.len(), 1024 * 1024);
    let short256 = hash_data_shake256_custom(b"data", 64);
    assert_eq!(&capped256[..64], short256.as_slice());

    let capped128 = hash_data_shake128_custom(b"data", 1024 * 1024 + 5);
    assert_eq!(capped128.len(), 1024 * 1024);
    let short128 = hash_data_shake128_custom(b"data", 64);
    assert_eq!(&capped128[..64], short128.as_slice());

    // Empty chunk list hashes as empty input.
    assert_eq!(hash_data_shake256_custom_chunks(&[], 32), hash_data_shake256_custom(b"", 32));
}

#[test]
fn hmac_dispatch_covers_all_fixed_algos_and_rejects_shake() {
    for (algo, _, len) in DIGEST_LENS {
        let out = hmac_with_algorithm(b"key", b"message", *algo);
        match algo {
            HashAlgorithm::Shake128 | HashAlgorithm::Shake256 => {
                assert!(
                    matches!(out, Err(HmacError::UnsupportedAlgorithm(_))),
                    "{algo:?} is an XOF and must be rejected for HMAC"
                );
            }
            _ => {
                let mac = out.unwrap();
                assert_eq!(mac.len(), *len, "{algo:?} HMAC length");
            }
        }
    }
    // HKDF inherits the same rejection through HMAC.
    assert!(matches!(
        hkdf(None, b"ikm", b"info", 32, HashAlgorithm::Shake256),
        Err(HmacError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn keypair_serialization_never_exposes_private_key() {
    let kp = generate_keypair(CurveType::K256).unwrap();
    let json = serde_json::to_string(&kp).unwrap();
    assert!(!json.contains(&*kp.private_key), "private key leaked into serde output");
    assert!(!json.contains("private_key"), "private_key field must be skipped: {json}");

    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["public_key"], serde_json::json!(kp.public_key));
    assert_eq!(v["address"], serde_json::json!(kp.address));
    assert_eq!(v["curve_type"], serde_json::json!("K256"));

    // Round-trip restores public data with an empty (skipped) secret.
    let restored: KeyPair = serde_json::from_str(&json).unwrap();
    assert!(restored.private_key.is_empty());
    assert_eq!(restored.public_key, kp.public_key);
    assert_eq!(restored.address, kp.address);

    // The explicit opt-in serializer is the only path that carries it.
    let with_priv = kp.to_serializable_with_private_key();
    assert_eq!(with_priv["private_key"], serde_json::Value::String((*kp.private_key).clone()));
}

#[test]
fn mlkem_and_zklogin_metadata_are_complete() {
    let kem_cases = [
        (CurveType::MlKem512, 1u8, 800usize),
        (CurveType::MlKem768, 3u8, 1_184usize),
        (CurveType::MlKem1024, 5u8, 1_568usize),
    ];
    for (curve, nist, pub_len) in kem_cases {
        let m = curve.metadata();
        assert_eq!(m.curve_type, curve);
        assert_eq!(m.family, AlgorithmFamily::PostQuantum, "{curve}");
        assert!(m.quantum_safe, "{curve} must be quantum-safe");
        assert!(!m.hybrid, "{curve}");
        assert_eq!(m.nist_level, Some(nist), "{curve}");
        assert_eq!(m.signature_size_hint, None, "{curve}: KEMs have no signature size");
        assert_eq!(m.public_key_size_hint, Some(pub_len), "{curve}");
        assert_eq!(m.usage_profile, UsageProfile::Specialized, "{curve}");
        assert!(!m.hd_wallet_derivation, "{curve}");
        assert!(!m.recommended, "{curve}");
    }

    let zk = CurveType::ZkLogin.metadata();
    assert_eq!(zk.family, AlgorithmFamily::Classical);
    assert!(!zk.quantum_safe);
    assert_eq!(zk.nist_level, None);
    assert_eq!(zk.signature_size_hint, None);
    assert_eq!(zk.public_key_size_hint, Some(32));
    assert_eq!(zk.usage_profile, UsageProfile::Specialized);
    assert!(!zk.recommended);
}
