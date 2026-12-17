// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! WASM bindings for `laza-crypto` / `lazacrypto-derive` (wasm-bindgen).
//!
//! Build: `wasm-pack build lazacrypto-wasm --target web`

#![deny(unsafe_code)]

mod hash;
mod hybrid_kem;
mod kem;
mod keys_api;
mod sign;
mod util;

pub use hash::hash_hex;
pub use hybrid_kem::{decapsulate_hybrid_hex, encapsulate_hybrid_json};
pub use kem::{decapsulate_hex, encapsulate_json};
pub use keys_api::{
    derive_seed_hex, generate_mnemonic, keygen_json, keypair_from_mnemonic_json,
    keypair_from_private_key_json,
};
pub use sign::{sign_hex, verify_bool};

use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    format!("lazacrypto-wasm {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use crate::hash::hash_hex_impl;
    use crate::hybrid_kem::{decapsulate_hybrid_hex_impl, encapsulate_hybrid_json_impl};
    use crate::kem::{decapsulate_hex_impl, encapsulate_json_impl};
    use crate::keys_api::{
        derive_seed_hex_impl, generate_mnemonic_impl, keygen_json_impl,
        keypair_from_mnemonic_json_impl, keypair_from_private_key_json_impl,
    };
    use crate::sign::{sign_hex_impl, verify_bool_impl};
    use lazacrypto_derive::{hex_decode, hex_encode};

    #[test]
    fn hash_hex_default_matches_sha3_256() {
        let a = hash_hex_impl(b"hello", None).unwrap();
        let b = hash_hex_impl(b"hello", Some("sha3-256")).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert!(hash_hex_impl(b"hello", Some("md5")).is_err());
    }

    #[test]
    fn sign_verify_roundtrip_via_impls() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let json = keypair_from_mnemonic_json_impl(phrase, None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["curve"].as_str().unwrap(), "K256Dilithium3");
        let private_key = v["private_key"].as_str().unwrap();
        let tagged = v["tagged_address"].as_str().unwrap();
        let sig = sign_hex_impl(private_key, None, b"hello world").unwrap();
        assert!(verify_bool_impl(tagged, &sig, b"hello world"));
        assert!(!verify_bool_impl(tagged, &sig, b"tampered"));
        assert!(!verify_bool_impl(tagged, "zz", b"hello world"));
    }

    #[test]
    fn keygen_defaults_to_k256_dilithium3() {
        let json = keygen_json_impl(None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["curve"].as_str().unwrap(), "K256Dilithium3");
    }

    #[test]
    fn generate_mnemonic_word_counts() {
        assert_eq!(generate_mnemonic_impl(None).unwrap().split_whitespace().count(), 12);
        assert_eq!(generate_mnemonic_impl(Some(24)).unwrap().split_whitespace().count(), 24);
        assert!(generate_mnemonic_impl(Some(15)).is_err());
    }

    #[test]
    fn keypair_from_private_key_roundtrip() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let json = keypair_from_mnemonic_json_impl(phrase, Some("K256")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let reimported =
            keypair_from_private_key_json_impl(v["private_key"].as_str().unwrap(), Some("K256"))
                .unwrap();
        let v2: serde_json::Value = serde_json::from_str(&reimported).unwrap();
        assert_eq!(v2["tagged_address"], v["tagged_address"]);
    }

    #[test]
    fn kem_roundtrip_via_impls() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let json = keypair_from_mnemonic_json_impl(phrase, Some("MlKem768")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let private_key = v["private_key"].as_str().unwrap();
        let public_key = v["public_key"].as_str().unwrap();
        assert!(sign_hex_impl(private_key, Some("MlKem768"), b"x").is_err());

        let encap_json = encapsulate_json_impl(public_key, None).unwrap();
        let e: serde_json::Value = serde_json::from_str(&encap_json).unwrap();
        let ciphertext = e["ciphertext"].as_str().unwrap();
        let shared = e["shared_secret"].as_str().unwrap();
        let recovered = decapsulate_hex_impl(private_key, ciphertext, None).unwrap();
        assert_eq!(recovered, shared);

        let mut tampered = hex_decode(ciphertext).unwrap();
        tampered[0] ^= 0xFF;
        let wrong = decapsulate_hex_impl(private_key, &hex_encode(&tampered), None).unwrap();
        assert_ne!(wrong, shared);
    }

    #[test]
    fn derive_seed_matches_reference_vector() {
        let seed_hex: String = (0u8..64).map(|b| format!("{b:02x}")).collect();
        let out = derive_seed_hex_impl(&seed_hex, "K256", None).unwrap();
        assert_eq!(out, "8bb42198bd794fdf3003ee5ceb6765ddc20d257a506e80cd9cdba2383f9a1b8a");
    }

    #[test]
    fn verify_bool_garbage_inputs_return_false() {
        assert!(!verify_bool_impl("", "00", b"x"));
        assert!(!verify_bool_impl("K256:zz", "00", b"x"));
        assert!(!verify_bool_impl("Nope:abcd", "00", b"x"));
        assert!(!verify_bool_impl("K256:abcd", "not-hex", b"x"));
    }

    #[test]
    fn hybrid_p384_mlkem1024_keygen_and_kem_roundtrip() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let json = keypair_from_mnemonic_json_impl(phrase, Some("P384r1MLKEM1024")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let private_key = v["private_key"].as_str().unwrap();
        let public_key = v["public_key"].as_str().unwrap();
        let tagged = v["tagged_address"].as_str().unwrap();
        assert!(tagged.starts_with("P384r1MLKEM1024:"));
        assert!(sign_hex_impl(private_key, Some("P384r1MLKEM1024"), b"x").is_err());

        let encap_json = encapsulate_hybrid_json_impl(public_key).unwrap();
        let e: serde_json::Value = serde_json::from_str(&encap_json).unwrap();
        let ciphertext = e["ciphertext"].as_str().unwrap();
        let shared = e["shared_secret"].as_str().unwrap();
        let recovered = decapsulate_hybrid_hex_impl(private_key, ciphertext).unwrap();
        assert_eq!(recovered, shared);

        let encap_json2 = encapsulate_hybrid_json_impl(tagged).unwrap();
        let e2: serde_json::Value = serde_json::from_str(&encap_json2).unwrap();
        let recovered2 =
            decapsulate_hybrid_hex_impl(private_key, e2["ciphertext"].as_str().unwrap()).unwrap();
        assert_eq!(recovered2, e2["shared_secret"].as_str().unwrap());

        let mut tampered = hex_decode(ciphertext).unwrap();
        tampered[120] ^= 0xFF;
        let wrong = decapsulate_hybrid_hex_impl(private_key, &hex_encode(&tampered)).unwrap();
        assert_ne!(wrong, shared);
    }

    #[test]
    fn input_limits_fail_closed() {
        let big = "aa".repeat(super::util::MAX_HEX_INPUT_BYTES + 1);
        assert!(derive_seed_hex_impl(&big, "K256", Some(32)).is_err());
        assert!(hash_hex_impl(&[0u8; 8], Some("sha3-256")).is_ok());
        let bad_label = "x".repeat(super::util::MAX_LABEL_BYTES + 1);
        let seed_hex = "00".repeat(64);
        assert!(derive_seed_hex_impl(&seed_hex, &bad_label, Some(32)).is_err());
    }
}
