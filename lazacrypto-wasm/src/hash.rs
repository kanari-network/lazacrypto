use laza_crypto::{hash_data, hash_data_with_algorithm};
use lazacrypto_derive::hex_encode;
use wasm_bindgen::prelude::*;

use crate::util::{js, parse_algo};

pub(crate) fn hash_hex_impl(data: &[u8], algo: Option<&str>) -> Result<String, String> {
    let digest = match algo.filter(|s| !s.is_empty()) {
        Some(name) => hash_data_with_algorithm(data, parse_algo(name)?),
        None => hash_data(data),
    };
    Ok(hex_encode(&digest))
}

#[wasm_bindgen(js_name = hashHex)]
pub fn hash_hex(data: &[u8], algo: Option<String>) -> Result<String, JsValue> {
    js(hash_hex_impl(data, algo.as_deref()))
}
