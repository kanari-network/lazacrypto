// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive API-surface tests: full generate/import/seed/mnemonic
//! round-trips for every curve, empty-message signing, non-signing
//! curves failing closed, prefix-table extraction, and CurveType
//! spelling strictness. Complements (does not duplicate) the
//! per-feature suites in `key_test`, `signatures_test`, and
//! `coverage_gaps_test`.

use std::str::FromStr;

use laza_crypto::keys::{
    CurveType, KeyPair, LAZA_KEY_PREFIX, LAZAFN_DSA_PREFIX, LAZAHYBRID_PREFIX, LAZAMLDSA_PREFIX,
    LAZAMLKEM_PREFIX, LAZAPQC_PREFIX, LAZASLHDSA_PREFIX, extract_raw_key, format_private_key,
    generate_keypair, generate_mnemonic, keypair_from_mnemonic, keypair_from_private_key,
    keypair_from_seed,
};
use laza_crypto::signatures::{sign_message, verify_signature, verify_signature_with_curve};

#[test]
fn every_curve_generate_import_seed_and_mnemonic_roundtrip() {
    let phrase = generate_mnemonic(12).unwrap();
    assert_eq!(phrase.split_whitespace().count(), 12);

    let mut curves: Vec<CurveType> = CurveType::ALL.to_vec();
    curves.extend([CurveType::MlKem512, CurveType::MlKem768, CurveType::MlKem1024]);

    for curve in curves {
        // Random generation -> tagged address parses back to the curve.
        let kp = generate_keypair(curve).unwrap();
        assert_eq!(
            KeyPair::parse_tagged_address(&kp.tagged_address()),
            Some((curve, kp.public_key.clone())),
            "{curve} tagged roundtrip"
        );

        // Formatted private key imports back to the identical keypair.
        let imported = keypair_from_private_key(&kp.private_key, curve).unwrap();
        assert_eq!(imported.address, kp.address, "{curve} private import address");
        assert_eq!(imported.public_key, kp.public_key, "{curve} private import pubkey");

        // Seed derivation is deterministic and seed-sensitive.
        let a1 = keypair_from_seed(&[7u8; 64], curve).unwrap();
        let a2 = keypair_from_seed(&[7u8; 64], curve).unwrap();
        assert_eq!(a1.address, a2.address, "{curve} seed determinism");
        let b = keypair_from_seed(&[8u8; 64], curve).unwrap();
        assert_ne!(a1.address, b.address, "{curve} seed sensitivity");

        // The same mnemonic reproduces the same keypair.
        let m1 = keypair_from_mnemonic(&phrase, curve).unwrap();
        let m2 = keypair_from_mnemonic(&phrase, curve).unwrap();
        assert_eq!(m1.address, m2.address, "{curve} mnemonic determinism");
    }

    // ZkLogin has no key material on any path.
    let kp = generate_keypair(CurveType::K256).unwrap();
    assert!(generate_keypair(CurveType::ZkLogin).is_err());
    assert!(keypair_from_seed(&[7u8; 64], CurveType::ZkLogin).is_err());
    assert!(keypair_from_private_key(&kp.private_key, CurveType::ZkLogin).is_err());
    assert!(keypair_from_mnemonic(&phrase, CurveType::ZkLogin).is_err());
}

#[test]
fn mnemonic_rejects_empty_garbage_and_bad_word_counts() {
    assert!(keypair_from_mnemonic("", CurveType::K256).is_err());
    assert!(keypair_from_mnemonic("   ", CurveType::K256).is_err());
    assert!(keypair_from_mnemonic("not a valid phrase at all", CurveType::K256).is_err());
    assert!(generate_mnemonic(0).is_err());
    assert!(generate_mnemonic(13).is_err());
    assert_eq!(generate_mnemonic(24).unwrap().split_whitespace().count(), 24);
}

#[test]
fn empty_message_roundtrip_and_tampering_on_representative_curves() {
    for curve in [
        CurveType::Ed25519,
        CurveType::K256,
        CurveType::Dilithium3,
        CurveType::FnDsa512,
        CurveType::K256Dilithium3,
    ] {
        let kp = generate_keypair(curve).unwrap();
        let sig = sign_message(&kp.private_key, b"", curve).unwrap();

        // Tagged-address verification (all shapes incl. hybrids).
        assert_eq!(
            verify_signature(&kp.tagged_address(), b"", &sig).unwrap(),
            true,
            "{curve} empty-message verify"
        );
        // Bare public-key verification for single-component keys.
        if !curve.is_hybrid() {
            assert_eq!(
                verify_signature_with_curve(&kp.public_key, b"", &sig, curve).unwrap(),
                true,
                "{curve} bare verify"
            );
        }

        // Tampered message must not verify.
        assert!(
            !matches!(verify_signature(&kp.tagged_address(), b"x", &sig), Ok(true)),
            "{curve} tampered message must not verify"
        );
        // Tampered signature must not verify (error or false, never true).
        let mut bad = sig.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert!(
            !matches!(verify_signature(&kp.tagged_address(), b"", &bad), Ok(true)),
            "{curve} tampered signature must not verify"
        );
    }
}

#[test]
fn non_signing_curves_fail_closed_on_sign_and_verify() {
    for curve in [CurveType::MlKem512, CurveType::MlKem768, CurveType::MlKem1024] {
        let kp = generate_keypair(curve).unwrap();
        assert!(sign_message(&kp.private_key, b"x", curve).is_err(), "{curve} sign");
        assert!(
            verify_signature_with_curve(&kp.public_key, b"x", &[0u8; 64], curve).is_err(),
            "{curve} verify"
        );
    }
    let k256 = generate_keypair(CurveType::K256).unwrap();
    assert!(sign_message(&k256.private_key, b"x", CurveType::ZkLogin).is_err());
}

#[test]
fn extract_raw_key_strips_every_known_prefix() {
    for prefix in [
        LAZA_KEY_PREFIX,
        LAZAPQC_PREFIX,
        LAZAMLDSA_PREFIX,
        LAZASLHDSA_PREFIX,
        LAZAFN_DSA_PREFIX,
        LAZAMLKEM_PREFIX,
        LAZAHYBRID_PREFIX,
    ] {
        let formatted = format!("{prefix}abcd");
        assert_eq!(extract_raw_key(&formatted), "abcd", "{prefix}");
    }
    // Unknown/absent prefixes pass through unchanged.
    assert_eq!(extract_raw_key("abcd"), "abcd");
    assert_eq!(extract_raw_key(""), "");
    assert_eq!(extract_raw_key("zzzzabcd"), "zzzzabcd");
    // format_private_key is the inverse for raw hex bodies.
    assert_eq!(extract_raw_key(&format_private_key("abcd")), "abcd");
    assert_eq!(extract_raw_key(&format_private_key("")), "");
}

#[test]
fn curve_type_spellings_are_strict() {
    for bad in ["", " K256", "K256 ", "k256", "SECP256K1", "Dilithium6"] {
        assert!(CurveType::from_str(bad).is_err(), "{bad:?} must be rejected");
    }
}
