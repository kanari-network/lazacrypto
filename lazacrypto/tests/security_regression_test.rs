// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Adversarial regression tests: tampering, transplanted signatures,
//! malformed encodings, boundary conditions and fail-closed paths
//! across the public API. Every test here asserts that bad input is
//! rejected (Err or Ok(false)) — never accepted, never panics.

use laza_crypto::hashs::{HashAlgorithm, hkdf, hkdf_expand, hkdf_extract, hmac_sha2_256};
use laza_crypto::keys::{
    CurveType, KeyPair, extract_raw_key, generate_keypair, keypair_from_private_key,
    keypair_from_seed,
};
use laza_crypto::signatures::{sign_message, verify_signature, verify_signature_with_curve};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- signature tampering & transplantation ----------

#[test]
fn signature_transplant_across_curves_never_verifies() {
    let msg = b"transfer 10 coins";
    let dil = generate_keypair(CurveType::Dilithium3).unwrap();
    let sig = sign_message(&dil.private_key, msg, CurveType::Dilithium3).unwrap();

    // Same signature bytes presented under a K256 voter identity.
    let k256_tagged = format!("K256:{}", dil.public_key);
    assert!(!matches!(verify_signature(&k256_tagged, msg, &sig), Ok(true)));

    // And the reverse: K256 signature under a Dilithium3 identity.
    let k256 = generate_keypair(CurveType::K256).unwrap();
    let ksig = sign_message(&k256.private_key, msg, CurveType::K256).unwrap();
    let dil_tagged = format!("Dilithium3:{}", k256.public_key);
    assert!(!matches!(verify_signature(&dil_tagged, msg, &ksig), Ok(true)));
}

#[test]
fn der_trailing_and_truncated_signatures_rejected() {
    let kp = generate_keypair(CurveType::K256).unwrap();
    let msg = b"hello";
    let sig = sign_message(&kp.private_key, msg, CurveType::K256).unwrap();

    let mut extended = sig.clone();
    extended.push(0x00);
    assert!(verify_signature_with_curve(&kp.public_key, msg, &extended, CurveType::K256).is_err());

    let truncated = &sig[..sig.len() - 1];
    assert!(!matches!(
        verify_signature_with_curve(&kp.public_key, msg, truncated, CurveType::K256),
        Ok(true)
    ));
}

#[test]
fn ed25519_wrong_length_signatures_rejected() {
    let kp = generate_keypair(CurveType::Ed25519).unwrap();
    let msg = b"hello";
    let sig = sign_message(&kp.private_key, msg, CurveType::Ed25519).unwrap();
    assert!(
        verify_signature_with_curve(&kp.public_key, msg, &sig[..63], CurveType::Ed25519).is_err()
    );
    let mut long = sig.clone();
    long.push(0x00);
    assert!(verify_signature_with_curve(&kp.public_key, msg, &long, CurveType::Ed25519).is_err());
}

#[test]
fn high_s_der_rejected_for_all_ecdsa_curves() {
    let msg = b"high-s probe";
    macro_rules! check_high_s {
        ($curve:expr, $sig_ty:ty) => {{
            let kp = generate_keypair($curve).unwrap();
            let der = sign_message(&kp.private_key, msg, $curve).unwrap();
            let parsed: $sig_ty = <$sig_ty>::from_der(&der).unwrap();
            let high = <$sig_ty>::from_scalars(parsed.r().to_bytes(), (-parsed.s()).to_bytes())
                .unwrap()
                .to_der();
            assert!(
                verify_signature_with_curve(&kp.public_key, msg, high.as_bytes(), $curve).is_err(),
                "{} must reject high-S",
                $curve
            );
        }};
    }
    check_high_s!(CurveType::K256, k256::ecdsa::Signature);
    check_high_s!(CurveType::P256, p256::ecdsa::Signature);
    check_high_s!(CurveType::P384, p384::ecdsa::Signature);
    check_high_s!(CurveType::P521, p521::ecdsa::Signature);
}

#[test]
fn oversized_message_rejected_before_verify() {
    let kp = generate_keypair(CurveType::Ed25519).unwrap();
    let sig = sign_message(&kp.private_key, b"small", CurveType::Ed25519).unwrap();
    let huge = vec![0u8; 16 * 1024 * 1024 + 1];
    assert!(verify_signature_with_curve(&kp.public_key, &huge, &sig, CurveType::Ed25519).is_err());
}

// ---------- key import malformed forms ----------

#[test]
fn private_key_import_rejects_whitespace_case_and_prefix_damage() {
    let kp = generate_keypair(CurveType::K256).unwrap();
    let raw = extract_raw_key(&kp.private_key).to_string();

    // Leading/trailing whitespace is not silently accepted by the lib API.
    assert!(keypair_from_private_key(&format!(" {}", *kp.private_key), CurveType::K256).is_err());
    assert!(keypair_from_private_key(&format!("{} ", *kp.private_key), CurveType::K256).is_err());

    // Uppercase prefix is not the recognized prefix and not hex.
    assert!(keypair_from_private_key(&format!("LAZAMACRO{raw}"), CurveType::K256).is_err());

    // 0x-prefixed raw hex is not an accepted private-key form.
    assert!(keypair_from_private_key(&format!("0x{raw}"), CurveType::K256).is_err());

    // Empty and prefix-only strings.
    for bad in ["", "lazamacro", "lazamacro:", ":"] {
        assert!(keypair_from_private_key(bad, CurveType::K256).is_err(), "{bad:?}");
    }
}

// ---------- seed derivation boundaries ----------

#[test]
fn seed_derivation_length_guards_and_p521_masking() {
    // Short seeds are rejected; exactly 64 bytes works.
    assert!(keypair_from_seed(&[1u8; 63], CurveType::Dilithium3).is_err());
    assert!(keypair_from_seed(&[1u8; 64], CurveType::Dilithium3).is_ok());

    // P-521 derivation masks candidates to 521 bits: many seeds must
    // all derive successfully (no scalar >= order escapes).
    for i in 0..16u8 {
        assert!(
            keypair_from_seed(&[i.wrapping_add(1); 64], CurveType::P521).is_ok(),
            "seed {i} must derive a valid P521 key"
        );
    }
}

// ---------- tagged address parsing edges ----------

#[test]
fn tagged_address_parse_edges() {
    assert_eq!(KeyPair::parse_tagged_address(""), None);
    assert_eq!(KeyPair::parse_tagged_address(":"), None);
    assert_eq!(KeyPair::parse_tagged_address("NoSuchCurve:abcd"), None);
    assert_eq!(KeyPair::parse_tagged_address("K256:"), Some((CurveType::K256, String::new())));
    assert_eq!(
        KeyPair::parse_tagged_address("K256Dilithium3:aa:bb"),
        Some((CurveType::K256Dilithium3, "aa:bb".to_string()))
    );
}

// ---------- HMAC/HKDF boundaries ----------

#[test]
fn hmac_blocksize_boundary_keys() {
    // Keys of exactly block size (64B for SHA-256) are used as-is;
    // one byte longer switches to hashed-key normalization.
    assert_eq!(
        hex(&hmac_sha2_256(&[b'a'; 64], b"x")),
        "b65ca3a3235f948bc0e6bd747532c54a983b54ddad1a4d1bd8b958e065b1cab4"
    );
    assert_eq!(
        hex(&hmac_sha2_256(&[b'a'; 65], b"x")),
        "5c8ad20f6d25c86ccfc9774f1c0ca49d3675f3a112d9905cce286e2636681b75"
    );
    assert_eq!(
        hex(&hmac_sha2_256(b"", b"x")),
        "4cbc96099a6467ce002461f10549b4898265ebe6188b45efacc44293516e62c4"
    );
}

#[test]
fn hkdf_boundaries() {
    // Maximum legal output for SHA-256 (255 * 32) works.
    let okm = hkdf(None, b"ikm", b"info", 255 * 32, HashAlgorithm::Sha2_256).unwrap();
    assert_eq!(okm.len(), 255 * 32);

    // None salt defaults to HashLen zero bytes; an explicit empty
    // salt pads to the same all-zero HMAC block, so results coincide
    // (pinned here so the equivalence is intentional, not accidental).
    let a = hkdf_extract(None, b"ikm", HashAlgorithm::Sha2_256).unwrap();
    let b = hkdf_extract(Some(&[]), b"ikm", HashAlgorithm::Sha2_256).unwrap();
    assert_eq!(a, b);

    // PRK of wrong length is rejected by expand.
    assert!(hkdf_expand(&a[..31], b"", 32, HashAlgorithm::Sha2_256).is_err());
    assert!(hkdf_expand(&[], b"", 32, HashAlgorithm::Sha2_256).is_err());
}
