use laza_crypto::keys::{
    KeyPair, generate_keypair, generate_mnemonic as laza_generate_mnemonic, keypair_from_mnemonic,
    keypair_from_private_key,
};
use lazacrypto_derive::{hex_encode, keypair_json as derive_keypair_json};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::util::{MAX_HEX_INPUT_BYTES, MAX_LABEL_BYTES, decode_hex_secret, js, parse_curve};

fn keypair_json(kp: &KeyPair) -> String {
    derive_keypair_json(
        &kp.curve_type.to_string(),
        &kp.private_key,
        &kp.public_key,
        &kp.address,
        &kp.tagged_address(),
        false,
    )
}

pub(crate) fn keygen_json_impl(curve: Option<&str>) -> Result<String, String> {
    let kp = generate_keypair(parse_curve(curve)?).map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

pub(crate) fn keypair_from_mnemonic_json_impl(
    phrase: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let kp = keypair_from_mnemonic(phrase, parse_curve(curve)?).map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

pub(crate) fn keypair_from_private_key_json_impl(
    private_key: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let kp = keypair_from_private_key(private_key.trim(), parse_curve(curve)?)
        .map_err(|e| e.to_string())?;
    Ok(keypair_json(&kp))
}

pub(crate) fn generate_mnemonic_impl(words: Option<u32>) -> Result<String, String> {
    laza_generate_mnemonic(words.unwrap_or(12) as usize).map_err(|e| e.to_string())
}

pub(crate) fn derive_seed_hex_impl(
    seed_hex: &str,
    label: &str,
    out_len: Option<u32>,
) -> Result<String, String> {
    if label.len() > MAX_LABEL_BYTES {
        return Err("label too large".to_string());
    }
    let mut seed = decode_hex_secret(seed_hex, MAX_HEX_INPUT_BYTES)?;
    let derived =
        lazacrypto_derive::derive_mnemonic_seed(&seed, label, out_len.unwrap_or(32) as usize);
    seed.zeroize();
    Ok(hex_encode(&derived))
}

#[wasm_bindgen(js_name = keygenJson)]
pub fn keygen_json(curve: Option<String>) -> Result<String, JsValue> {
    js(keygen_json_impl(curve.as_deref()))
}

#[wasm_bindgen(js_name = keypairFromMnemonicJson)]
pub fn keypair_from_mnemonic_json(phrase: &str, curve: Option<String>) -> Result<String, JsValue> {
    js(keypair_from_mnemonic_json_impl(phrase, curve.as_deref()))
}

#[wasm_bindgen(js_name = keypairFromPrivateKeyJson)]
pub fn keypair_from_private_key_json(
    private_key: &str,
    curve: Option<String>,
) -> Result<String, JsValue> {
    js(keypair_from_private_key_json_impl(private_key, curve.as_deref()))
}

#[wasm_bindgen(js_name = generateMnemonic)]
pub fn generate_mnemonic(words: Option<u32>) -> Result<String, JsValue> {
    js(generate_mnemonic_impl(words))
}

#[wasm_bindgen(js_name = deriveSeedHex)]
pub fn derive_seed_hex(
    seed_hex: &str,
    label: &str,
    out_len: Option<u32>,
) -> Result<String, JsValue> {
    js(derive_seed_hex_impl(seed_hex, label, out_len))
}
