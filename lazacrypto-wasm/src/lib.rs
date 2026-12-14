// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! lazacrypto-wasm: WebAssembly (`wasm-bindgen`) bindings for
//! `laza-crypto` and `lazacrypto-derive`, for use from JavaScript/Web apps.
//!
//! Build with wasm-pack (produces JS glue + `.wasm` in `pkg/`):
//!
//! ```text
//! wasm-pack build lazacrypto-wasm --target web
//! ```
//!
//! Randomness (`keygenJson`) uses the browser's
//! `Crypto.getRandomValues` through getrandom's wasm backend, so it
//! requires a secure context (HTTPS or localhost).
//!
//! Note: the secp256k1 recovery/BIP-340 Schnorr helpers
//! (`signatures::secp256k1_helpers`) are stubbed on wasm32 — the C
//! `secp256k1-sys` FFI is unavailable there. Everything else (hashing,
//! key generation, signing, verification incl. PQC/hybrid) works.
//!
//! Each exported function is a thin `wasm-bindgen` wrapper over an
//! `*_impl` core function returning `Result<_, String>`, so the logic
//! stays unit-testable on native targets (where `JsValue` cannot be
//! constructed).

use std::str::FromStr;

use wasm_bindgen::prelude::*;

use laza_crypto::keys::{
    CurveType, KeyPair, generate_keypair, generate_mnemonic as laza_generate_mnemonic,
    keypair_from_mnemonic, keypair_from_private_key,
};
use laza_crypto::signatures::{sign_message, verify_signature};
use laza_crypto::{
    HashAlgorithm, MlKemLevel, decapsulate_with_level, encapsulate_with_level, hash_data,
    hash_data_with_algorithm,
};

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err("hex string has odd length".to_string());
    }
    let bytes = s.as_bytes();
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex character: {}", c as char)),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push(val(pair[0])? << 4 | val(pair[1])?);
    }
    Ok(out)
}

fn parse_curve(name: Option<&str>) -> Result<CurveType, String> {
    // JS-facing default: the K256 + Dilithium3 hybrid (classical +
    // post-quantum) unless the caller names another curve explicitly.
    let name = name.filter(|s| !s.is_empty()).unwrap_or("K256Dilithium3");
    CurveType::from_str(name).map_err(|_| {
        format!(
            "unknown curve '{name}' (valid: K256, P256, P384, P521, Ed25519, Dilithium2, \
             Dilithium3, Dilithium5, SphincsPlusSha256Robust, Falcon512, \
             Falcon1024, MlKem512, MlKem768, MlKem1024, Ed25519Dilithium3, \
             K256Dilithium3)"
        )
    })
}

fn parse_algo(name: &str) -> Result<HashAlgorithm, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "sha2-224" => HashAlgorithm::Sha2_224,
        "sha2-256" => HashAlgorithm::Sha2_256,
        "sha2-384" => HashAlgorithm::Sha2_384,
        "sha2-512" => HashAlgorithm::Sha2_512,
        "sha2-512/224" => HashAlgorithm::Sha2_512_224,
        "sha2-512/256" => HashAlgorithm::Sha2_512_256,
        "sha3-256" => HashAlgorithm::Sha3_256,
        "sha3-512" => HashAlgorithm::Sha3_512,
        "keccak256" => HashAlgorithm::Keccak256,
        "keccak384" => HashAlgorithm::Keccak384,
        "keccak512" => HashAlgorithm::Keccak512,
        "blake2b" => HashAlgorithm::Blake2b,
        "blake2s" => HashAlgorithm::Blake2s,
        "blake3" => HashAlgorithm::Blake3,
        "ripemd160" => HashAlgorithm::Ripemd160,
        "shake128" => HashAlgorithm::Shake128,
        "shake256" => HashAlgorithm::Shake256,
        other => return Err(format!("unknown hash algorithm '{other}'")),
    })
}

fn keypair_json(kp: &KeyPair) -> String {
    serde_json::json!({
        "curve": kp.curve_type.to_string(),
        "private_key": *kp.private_key,
        "public_key": kp.public_key,
        "address": kp.address,
        "tagged_address": kp.tagged_address(),
    })
    .to_string()
}

// ---------- core logic (native-testable) ----------

fn hash_hex_impl(data: &[u8], algo: Option<&str>) -> Result<String, String> {
    let digest = match algo.filter(|s| !s.is_empty()) {
        Some(name) => hash_data_with_algorithm(data, parse_algo(name)?),
        None => hash_data(data),
    };
    Ok(hex_encode(&digest))
}

fn keygen_json_impl(curve: Option<&str>) -> Result<String, String> {
    let kp = generate_keypair(parse_curve(curve)?).map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

fn keypair_from_mnemonic_json_impl(phrase: &str, curve: Option<&str>) -> Result<String, String> {
    let kp = keypair_from_mnemonic(phrase, parse_curve(curve)?).map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

fn sign_hex_impl(private_key: &str, curve: Option<&str>, message: &[u8]) -> Result<String, String> {
    let sig = sign_message(private_key.trim(), message, parse_curve(curve)?)
        .map_err(|e| e.to_string())?;
    Ok(hex_encode(&sig))
}

fn verify_bool_impl(address: &str, signature_hex: &str, message: &[u8]) -> bool {
    let Ok(sig) = hex_decode(signature_hex.trim()) else {
        return false;
    };
    verify_signature(address.trim(), message, &sig).unwrap_or(false)
}

fn generate_mnemonic_impl(words: Option<u32>) -> Result<String, String> {
    laza_generate_mnemonic(words.unwrap_or(12) as usize).map_err(|e| e.to_string())
}

fn keypair_from_private_key_json_impl(
    private_key: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let kp = keypair_from_private_key(private_key.trim(), parse_curve(curve)?)
        .map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

fn parse_level(curve: Option<&str>) -> Result<MlKemLevel, String> {
    Ok(match curve.filter(|s| !s.is_empty()).unwrap_or("MlKem768") {
        "MlKem512" | "ML-KEM-512" => MlKemLevel::MlKem512,
        "MlKem768" | "ML-KEM-768" => MlKemLevel::MlKem768,
        "MlKem1024" | "ML-KEM-1024" => MlKemLevel::MlKem1024,
        other => {
            return Err(format!(
                "curve '{other}' is not an ML-KEM level (valid: MlKem512, MlKem768, MlKem1024)"
            ));
        }
    })
}

/// Public-key input may be raw hex or a tagged address (`MlKem768:<hex>`).
fn public_key_from_input(input: &str) -> Result<Vec<u8>, String> {
    let input = input.trim();
    let hex_part = match input.split_once(':') {
        Some((_, rest)) => rest,
        None => input,
    };
    hex_decode(hex_part)
}

/// Private-key input may be a raw seed hex or a laza wallet format string
/// (`kanamlkem<seed-hex>:<pubkey-hex>`); the seed is the part before ':'.
fn seed_from_private_input(input: &str) -> Result<Vec<u8>, String> {
    let raw = laza_crypto::keys::extract_raw_key(input.trim());
    let seed_hex = raw.split(':').next().unwrap_or(raw);
    hex_decode(seed_hex)
}

fn encapsulate_json_impl(public_key_input: &str, curve: Option<&str>) -> Result<String, String> {
    let level = parse_level(curve)?;
    let public_key = public_key_from_input(public_key_input)?;
    let encap = encapsulate_with_level(level, &public_key).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "ciphertext": hex_encode(&encap.ciphertext),
        "shared_secret": hex_encode(&*encap.shared_secret),
    })
    .to_string())
}

fn decapsulate_hex_impl(
    private_key_input: &str,
    ciphertext_hex: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let level = parse_level(curve)?;
    let seed = seed_from_private_input(private_key_input)?;
    let ciphertext = hex_decode(ciphertext_hex.trim())?;
    let secret = decapsulate_with_level(level, &seed, &ciphertext).map_err(|e| e.to_string())?;
    Ok(hex_encode(&*secret))
}

fn derive_seed_hex_impl(
    seed_hex: &str,
    label: &str,
    out_len: Option<u32>,
) -> Result<String, String> {
    let seed = hex_decode(seed_hex.trim())?;
    let derived =
        lazacrypto_derive::derive_mnemonic_seed(&seed, label, out_len.unwrap_or(32) as usize);
    Ok(hex_encode(&derived))
}

// ---------- wasm-bindgen exports ----------

/// Package version string.
#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    format!("lazacrypto-wasm {}", env!("CARGO_PKG_VERSION"))
}

/// Hash `data` and return the digest as hex.
/// `algo` is optional (default sha3-256); see the CLI for all names.
#[wasm_bindgen(js_name = hashHex)]
pub fn hash_hex(data: &[u8], algo: Option<String>) -> Result<String, JsValue> {
    hash_hex_impl(data, algo.as_deref()).map_err(|e| JsValue::from_str(&e))
}

/// Generate a random keypair; returns JSON
/// `{curve, private_key, public_key, address, tagged_address}`.
/// Curve defaults to `K256Dilithium3` (secp256k1 + ML-DSA-65 hybrid).
/// Treat `private_key` as secret.
#[wasm_bindgen(js_name = keygenJson)]
pub fn keygen_json(curve: Option<String>) -> Result<String, JsValue> {
    keygen_json_impl(curve.as_deref()).map_err(|e| JsValue::from_str(&e))
}

/// Derive a keypair from a BIP39 mnemonic phrase; returns the same JSON
/// shape as `keygenJson`.
#[wasm_bindgen(js_name = keypairFromMnemonicJson)]
pub fn keypair_from_mnemonic_json(phrase: &str, curve: Option<String>) -> Result<String, JsValue> {
    keypair_from_mnemonic_json_impl(phrase, curve.as_deref()).map_err(|e| JsValue::from_str(&e))
}

/// Sign `message` with `private_key` (laza prefixed format or raw hex);
/// returns the signature as hex. Curve defaults to `K256Dilithium3`.
#[wasm_bindgen(js_name = signHex)]
pub fn sign_hex(
    private_key: &str,
    curve: Option<String>,
    message: &[u8],
) -> Result<String, JsValue> {
    sign_hex_impl(private_key, curve.as_deref(), message).map_err(|e| JsValue::from_str(&e))
}

/// Verify `signature_hex` over `message` for a tagged address
/// (e.g. `"K256:0x..."`). Returns false on any error or mismatch.
#[wasm_bindgen(js_name = verifyBool)]
pub fn verify_bool(address: &str, signature_hex: &str, message: &[u8]) -> bool {
    verify_bool_impl(address, signature_hex, message)
}

/// Generate a new BIP39 mnemonic phrase. `words` is 12 (default) or 24.
#[wasm_bindgen(js_name = generateMnemonic)]
pub fn generate_mnemonic(words: Option<u32>) -> Result<String, JsValue> {
    generate_mnemonic_impl(words).map_err(|e| JsValue::from_str(&e))
}

/// Derive the keypair (public key/address/tagged address) from a private
/// key; returns the same JSON shape as `keygenJson`. Curve defaults to
/// `K256Dilithium3`.
#[wasm_bindgen(js_name = keypairFromPrivateKeyJson)]
pub fn keypair_from_private_key_json(
    private_key: &str,
    curve: Option<String>,
) -> Result<String, JsValue> {
    keypair_from_private_key_json_impl(private_key, curve.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

/// Encapsulate a fresh shared secret to an ML-KEM public key (raw hex or
/// tagged address `MlKem768:<hex>`). Returns JSON
/// `{ciphertext, shared_secret}` (both hex). Curve defaults to `MlKem768`.
/// ML-KEM keys establish shared secrets — they cannot sign; use this
/// instead of `signHex` for MlKem keypairs.
#[wasm_bindgen(js_name = encapsulateJson)]
pub fn encapsulate_json(public_key: &str, curve: Option<String>) -> Result<String, JsValue> {
    encapsulate_json_impl(public_key, curve.as_deref()).map_err(|e| JsValue::from_str(&e))
}

/// Decapsulate `ciphertext_hex` with an ML-KEM private key (raw seed hex
/// or laza wallet format). Returns the shared secret as hex. Tampered
/// ciphertexts yield a pseudorandom secret (FIPS 203 implicit rejection),
/// never the original secret. Curve defaults to `MlKem768`.
#[wasm_bindgen(js_name = decapsulateHex)]
pub fn decapsulate_hex(
    private_key: &str,
    ciphertext_hex: &str,
    curve: Option<String>,
) -> Result<String, JsValue> {
    decapsulate_hex_impl(private_key, ciphertext_hex, curve.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

/// Domain-separated sub-seed derivation (`lazacrypto-derive`, SHAKE256):
/// derive `out_len` bytes (default 32) from a BIP39 seed given as hex,
/// under `label`. Returns hex.
#[wasm_bindgen(js_name = deriveSeedHex)]
pub fn derive_seed_hex(
    seed_hex: &str,
    label: &str,
    out_len: Option<u32>,
) -> Result<String, JsValue> {
    derive_seed_hex_impl(seed_hex, label, out_len).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // No explicit curve: the JS-facing default is K256Dilithium3.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let json = keypair_from_mnemonic_json_impl(phrase, None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["curve"].as_str().unwrap(), "K256Dilithium3");
        let private_key = v["private_key"].as_str().unwrap();
        let tagged = v["tagged_address"].as_str().unwrap();
        assert!(tagged.starts_with("K256Dilithium3:"));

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
        assert!(v["tagged_address"].as_str().unwrap().starts_with("K256Dilithium3:"));
        // Changing curve back to a classical one still works explicitly.
        let json = keypair_from_mnemonic_json_impl(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Some("K256"),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["curve"].as_str().unwrap(), "K256");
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
        // ML-KEM keypair cannot sign — encapsulate/decapsulate is its flow.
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

        // Tampered ciphertext: implicit rejection yields a different secret.
        let mut tampered = hex_decode(ciphertext).unwrap();
        tampered[0] ^= 0xFF;
        let wrong = decapsulate_hex_impl(private_key, &hex_encode(&tampered), None).unwrap();
        assert_ne!(wrong, shared);
    }

    #[test]
    fn derive_seed_matches_reference_vector() {
        let seed_hex: String = (0u8..64).map(|b| format!("{b:02x}")).collect();
        let out = derive_seed_hex_impl(&seed_hex, "K256", None).unwrap();
        assert_eq!(out, "15d524df8f39721624b3f2a1d6b8407b20030e79ff6220e838000cd4db767048");
    }
}
