use laza_crypto::signatures::{sign_message, verify_signature};
use lazacrypto_derive::hex_encode;
use wasm_bindgen::prelude::*;

use crate::util::{MAX_HEX_INPUT_BYTES, decode_hex_limited, ensure_message_len, js, parse_curve};

pub(crate) fn sign_hex_impl(
    private_key: &str,
    curve: Option<&str>,
    message: &[u8],
) -> Result<String, String> {
    ensure_message_len(message)?;
    let sig = sign_message(private_key.trim(), message, parse_curve(curve)?)
        .map_err(|e| e.to_string())?;
    Ok(hex_encode(&sig))
}

pub(crate) fn verify_bool_impl(address: &str, signature_hex: &str, message: &[u8]) -> bool {
    if ensure_message_len(message).is_err() || signature_hex.trim().len() > MAX_HEX_INPUT_BYTES {
        return false;
    }
    let Ok(sig) = decode_hex_limited(signature_hex, MAX_HEX_INPUT_BYTES) else {
        return false;
    };
    verify_signature(address.trim(), message, &sig).unwrap_or(false)
}

#[wasm_bindgen(js_name = signHex)]
pub fn sign_hex(
    private_key: &str,
    curve: Option<String>,
    message: &[u8],
) -> Result<String, JsValue> {
    js(sign_hex_impl(private_key, curve.as_deref(), message))
}

#[wasm_bindgen(js_name = verifyBool)]
pub fn verify_bool(address: &str, signature_hex: &str, message: &[u8]) -> bool {
    verify_bool_impl(address, signature_hex, message)
}
