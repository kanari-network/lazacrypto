use laza_crypto::keys::{decapsulate_p384_mlkem1024, encapsulate_p384_mlkem1024};
use lazacrypto_derive::hex_encode;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::util::{MAX_HEX_INPUT_BYTES, decode_hex_secret, hybrid_public_key, js, kem_json};

pub(crate) fn encapsulate_hybrid_json_impl(public_key_input: &str) -> Result<String, String> {
    let public_key = hybrid_public_key(public_key_input)?;
    let (ciphertext, shared_secret) =
        encapsulate_p384_mlkem1024(&public_key).map_err(|e| e.to_string())?;
    Ok(kem_json(&ciphertext, shared_secret.as_slice()))
}

pub(crate) fn decapsulate_hybrid_hex_impl(
    private_key: &str,
    ciphertext_hex: &str,
) -> Result<String, String> {
    let mut ciphertext = decode_hex_secret(ciphertext_hex, MAX_HEX_INPUT_BYTES)?;
    let secret =
        decapsulate_p384_mlkem1024(private_key.trim(), &ciphertext).map_err(|e| e.to_string())?;
    ciphertext.zeroize();
    Ok(hex_encode(&*secret))
}

#[wasm_bindgen(js_name = encapsulateHybridJson)]
pub fn encapsulate_hybrid_json(public_key: &str) -> Result<String, JsValue> {
    js(encapsulate_hybrid_json_impl(public_key))
}

#[wasm_bindgen(js_name = decapsulateHybridHex)]
pub fn decapsulate_hybrid_hex(private_key: &str, ciphertext_hex: &str) -> Result<String, JsValue> {
    js(decapsulate_hybrid_hex_impl(private_key, ciphertext_hex))
}
