#![no_main]

use libfuzzer_sys::fuzz_target;
use laza_crypto::keys::CurveType;
use laza_crypto::signatures::{verify_signature, verify_signature_with_curve};

/// Fuzz signature verification entry points. Input layout:
/// `[addr_len: u8][sig_len: u16 LE][address][signature][message]`
/// (lengths clamped to the same caps the APIs enforce). Arbitrary
/// input must never panic — only Ok(bool)/Err.
fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let addr_len = (data[0] as usize).min(512);
    let sig_len = usize::from(u16::from_le_bytes([data[1], data[2]])).min(8192);
    let rest = &data[3..];
    if rest.len() < addr_len + sig_len {
        return;
    }
    let address = String::from_utf8_lossy(&rest[..addr_len]);
    let signature = &rest[addr_len..addr_len + sig_len];
    let message = &rest[addr_len + sig_len..];

    let _ = verify_signature(&address, message, signature);

    const CURVES: &[CurveType] = &[
        CurveType::K256,
        CurveType::P256,
        CurveType::Ed25519,
        CurveType::Dilithium3,
        CurveType::K256Dilithium3,
        CurveType::SphincsPlusSha256Robust,
    ];
    let curve = CURVES[(data[0] as usize) % CURVES.len()];
    let _ = verify_signature_with_curve(&address, message, signature, curve);
});
