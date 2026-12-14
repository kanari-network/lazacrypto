#![no_main]

use libfuzzer_sys::fuzz_target;
use laza_crypto::keys::{CurveType, keypair_from_mnemonic, keypair_from_private_key};

/// Fuzz private-key / mnemonic import paths: arbitrary input must
/// never panic (only Ok/Err), for representative classical, PQC,
/// hybrid and KEM curves.
fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(&data[..data.len().min(8192)]);
    for curve in [
        CurveType::K256,
        CurveType::Ed25519,
        CurveType::Dilithium3,
        CurveType::MlKem768,
        CurveType::K256Dilithium3,
    ] {
        let _ = keypair_from_private_key(&s, curve);
        let _ = keypair_from_mnemonic(&s, curve);
    }
});
