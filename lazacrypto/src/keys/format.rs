// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Laza private-key prefixes and formatting helpers.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// Prefix used for Laza private keys.
///
/// Formatted keys use the `lazamacro*` family below. Only these
/// prefixes are accepted on import.
pub const LAZA_KEY_PREFIX: &str = "lazamacro";

/// Additional known prefixes
pub const LAZAPQC_PREFIX: &str = "lazamacropqc";
pub const LAZAMLDSA_PREFIX: &str = "lazamacromldsa";
pub const LAZASLHDSA_PREFIX: &str = "lazamacroslh";
pub const LAZAFN_DSA_PREFIX: &str = "lazamacrofalcon";
pub const LAZAMLKEM_PREFIX: &str = "lazamacromlkem";
pub const LAZAHYBRID_PREFIX: &str = "lazamacrohybrid";

pub(crate) const MAX_FORMATTED_PRIVATE_KEY_LEN: usize = 128 * 1024;

/// Securely encode bytes to hex string using a zeroizing buffer.
///
/// This prevents intermediate allocations from leaking sensitive data in memory dumps.
pub(crate) fn secure_hex_encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut result = String::with_capacity(bytes.len() * 2);
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

    for &byte in bytes {
        result.push(HEX_CHARS[(byte >> 4) as usize] as char);
        result.push(HEX_CHARS[(byte & 0x0F) as usize] as char);
    }

    Zeroizing::new(result)
}

/// Constant-time check if a string starts with a given prefix.
///
/// Prevents timing attacks that could leak information about key formats.
pub(crate) fn constant_time_starts_with(s: &str, prefix: &str) -> bool {
    let s_bytes = s.as_bytes();
    let prefix_bytes = prefix.as_bytes();

    if prefix_bytes.len() > s_bytes.len() {
        return false;
    }

    let s_prefix = &s_bytes[..prefix_bytes.len()];
    s_prefix.ct_eq(prefix_bytes).into()
}

/// Format a raw hex private key with the Laza prefix.
#[must_use]
pub fn format_private_key(raw_key: &str) -> String {
    format!("{}{}", LAZA_KEY_PREFIX, raw_key)
}

/// Extract the raw hex key from a formatted private key using constant-time comparison.
/// Checks all `lazamacro*` prefixes in constant time to avoid leaking
/// key type via timing. Specific prefixes are tested before the base
/// prefix (`lazamacro` is a prefix of the other values), first match wins.
#[must_use]
pub fn extract_raw_key(formatted_key: &str) -> &str {
    const PREFIXES: &[&str] = &[
        LAZAHYBRID_PREFIX,
        LAZAMLDSA_PREFIX,
        LAZASLHDSA_PREFIX,
        LAZAFN_DSA_PREFIX,
        LAZAMLKEM_PREFIX,
        LAZAPQC_PREFIX,
        LAZA_KEY_PREFIX,
    ];
    let mut offset: u32 = 0;
    let mut found = Choice::from(0u8);

    // Check each prefix; ct_eq inside is constant-time, selection is constant-time
    for prefix in PREFIXES {
        let c = Choice::from(constant_time_starts_with(formatted_key, prefix) as u8);
        let not_found = !found;
        let select = c & not_found;
        offset =
            ConditionallySelectable::conditional_select(&offset, &(prefix.len() as u32), select);
        found |= c;
    }

    &formatted_key[offset as usize..]
}

/// Skip the uncompressed EC point prefix (0x04) safely.
pub(crate) fn skip_uncompressed_point_prefix(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }

    if bytes[0] == 0x04 && bytes.len() > 1 { &bytes[1..] } else { bytes }
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`
/// (`--cfg kani`); normal builds never see this module. Bounded
/// arbitrary inputs prove the slicing in `extract_raw_key` cannot
/// panic and always strips exactly the first matching prefix
/// (specific prefixes before the base `lazamacro`, mirroring the
/// implementation's ordering). See `.github/workflows/kani.yml`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn extract_raw_key_suffix_and_stripped_length() {
        let bytes: Vec<u8> = kani::any();
        kani::assume(bytes.len() <= 48);
        if let Ok(input) = String::from_utf8(bytes) {
            let out = extract_raw_key(&input);
            // Result is always a suffix of the input (no panic, in bounds).
            assert!(input.ends_with(out));
            // Stripped length matches first-match-wins prefix order.
            let prefixes: [&str; 7] = [
                LAZAHYBRID_PREFIX,
                LAZAMLDSA_PREFIX,
                LAZASLHDSA_PREFIX,
                LAZAFN_DSA_PREFIX,
                LAZAMLKEM_PREFIX,
                LAZAPQC_PREFIX,
                LAZA_KEY_PREFIX,
            ];
            let mut expected_len = input.len();
            for prefix in prefixes {
                if input.starts_with(prefix) {
                    expected_len = input.len() - prefix.len();
                    break;
                }
            }
            assert_eq!(out.len(), expected_len);
        }
    }
}
