use std::str::FromStr;

use laza_crypto::HashAlgorithm;
use laza_crypto::keys::{CurveType, KeyPair, MlKemLevel};
use lazacrypto_derive::{CURVE_NAMES, hex_decode};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

pub const MAX_HEX_INPUT_BYTES: usize = 256 * 1024;
pub const MAX_LABEL_BYTES: usize = 256;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

pub fn js<T>(r: Result<T, String>) -> Result<T, JsValue> {
    r.map_err(|e| JsValue::from_str(&e))
}

pub fn parse_curve(name: Option<&str>) -> Result<CurveType, String> {
    let name = name.filter(|s| !s.is_empty()).unwrap_or("K256Dilithium3");
    CurveType::from_str(name).map_err(|_| format!("unknown curve '{name}' (valid: {CURVE_NAMES})"))
}

pub fn parse_algo(name: &str) -> Result<HashAlgorithm, String> {
    HashAlgorithm::from_str(name)
        .map_err(|_| format!("unknown hash algorithm '{}'", name.to_ascii_lowercase()))
}

pub fn parse_mlkem_level(curve: Option<&str>) -> Result<MlKemLevel, String> {
    match curve.filter(|s| !s.is_empty()).unwrap_or("MlKem768") {
        "MlKem512" | "ML-KEM-512" => Ok(MlKemLevel::MlKem512),
        "MlKem768" | "ML-KEM-768" => Ok(MlKemLevel::MlKem768),
        "MlKem1024" | "ML-KEM-1024" => Ok(MlKemLevel::MlKem1024),
        other => Err(format!(
            "curve '{other}' is not an ML-KEM level (valid: MlKem512, MlKem768, MlKem1024)"
        )),
    }
}

pub fn decode_hex_limited(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let s = input.trim();
    let max_hex_len = max_bytes.saturating_mul(2).saturating_add(2); // optional 0x
    if s.len() > max_hex_len {
        return Err("hex input too large".to_string());
    }
    let out = hex_decode(s)?;
    if out.len() > max_bytes {
        return Err("decoded input too large".to_string());
    }
    Ok(out)
}

pub fn decode_hex_secret(input: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(decode_hex_limited(input, max_bytes)?))
}

pub fn ensure_message_len(message: &[u8]) -> Result<(), String> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err("message too large".to_string());
    }
    Ok(())
}

pub fn mlkem_public_key_bytes(input: &str) -> Result<Vec<u8>, String> {
    let input = input.trim();
    let hex_part = input.split_once(':').map(|(_, rest)| rest).unwrap_or(input);
    decode_hex_limited(hex_part, 4096)
}

pub fn mlkem_seed_bytes(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = laza_crypto::keys::extract_raw_key(input.trim());
    let seed_hex = raw.split(':').next().unwrap_or(raw);
    decode_hex_secret(seed_hex, 256)
}

pub fn hybrid_public_key(input: &str) -> Result<String, String> {
    let input = input.trim();
    if input.len() > MAX_HEX_INPUT_BYTES {
        return Err("public key too large".to_string());
    }
    if let Some((curve, key)) = KeyPair::parse_tagged_address(input) {
        if curve != CurveType::P384MlKem1024 {
            return Err(format!("curve '{curve}' is not P384r1MLKEM1024"));
        }
        return Ok(key);
    }
    Ok(input.to_string())
}

pub fn kem_json(ciphertext: &[u8], shared_secret: &[u8]) -> String {
    use lazacrypto_derive::hex_encode;
    serde_json::json!({
        "ciphertext": hex_encode(ciphertext),
        "shared_secret": hex_encode(shared_secret),
    })
    .to_string()
}
