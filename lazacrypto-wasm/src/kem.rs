use laza_crypto::keys::{decapsulate_with_level, encapsulate_with_level};
use lazacrypto_derive::hex_encode;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::util::{
    MAX_HEX_INPUT_BYTES, decode_hex_secret, js, kem_json, mlkem_public_key_bytes, mlkem_seed_bytes,
    parse_mlkem_level,
};

pub(crate) fn encapsulate_json_impl(
    public_key_input: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let level = parse_mlkem_level(curve)?;
    let public_key = mlkem_public_key_bytes(public_key_input)?;
    let encap = encapsulate_with_level(level, &public_key).map_err(|e| e.to_string())?;
    Ok(kem_json(&encap.ciphertext, encap.shared_secret.as_slice()))
}

pub(crate) fn decapsulate_hex_impl(
    private_key_input: &str,
    ciphertext_hex: &str,
    curve: Option<&str>,
) -> Result<String, String> {
    let level = parse_mlkem_level(curve)?;
    let mut seed = mlkem_seed_bytes(private_key_input)?;
    let mut ciphertext = decode_hex_secret(ciphertext_hex, MAX_HEX_INPUT_BYTES)?;
    let secret = decapsulate_with_level(level, &seed, &ciphertext).map_err(|e| e.to_string())?;
    seed.zeroize();
    ciphertext.zeroize();
    Ok(hex_encode(&*secret))
}

#[wasm_bindgen(js_name = encapsulateJson)]
pub fn encapsulate_json(public_key: &str, curve: Option<String>) -> Result<String, JsValue> {
    js(encapsulate_json_impl(public_key, curve.as_deref()))
}

#[wasm_bindgen(js_name = decapsulateHex)]
pub fn decapsulate_hex(
    private_key: &str,
    ciphertext_hex: &str,
    curve: Option<String>,
) -> Result<String, JsValue> {
    js(decapsulate_hex_impl(private_key, ciphertext_hex, curve.as_deref()))
}
