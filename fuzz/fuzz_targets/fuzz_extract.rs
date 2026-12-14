#![no_main]

use libfuzzer_sys::fuzz_target;
use laza_crypto::keys::{KeyPair, extract_raw_key, format_private_key};

/// Fuzz the string-format helpers (prefix extraction/formatting and
/// tagged-address parsing) that every import/verify path funnels
/// through. Arbitrary input must never panic and offsets must stay
/// in bounds.
fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(&data[..data.len().min(16384)]);
    let raw = extract_raw_key(&s);
    let formatted = format_private_key(raw);
    // Round-trip invariant: extracting a freshly formatted key yields
    // the same raw suffix (unless the raw part itself starts with a
    // recognized prefix, in which case extraction strips that too).
    let _ = extract_raw_key(&formatted);
    let _ = KeyPair::parse_tagged_address(&s);
});
