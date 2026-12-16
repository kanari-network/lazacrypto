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
#[allow(unsafe_code)] // harness-only: ASCII-assumed from_utf8_unchecked
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(32)]
    fn constant_time_starts_with_matches_prefix() {
        // Bounded ASCII inputs (same rationale as extract_raw_key harness):
        // avoids UTF-8 validation / iterator symbolic blowup in CBMC.
        let mut s_bytes = [0u8; 24];
        let mut p_bytes = [0u8; 16];
        for i in 0..24 {
            s_bytes[i] = kani::any::<u8>() % 128;
        }
        for i in 0..16 {
            p_bytes[i] = kani::any::<u8>() % 128;
        }
        let s_len: usize = kani::any();
        let p_len: usize = kani::any();
        kani::assume(s_len <= 24);
        kani::assume(p_len <= 16);
        // SAFETY: ASCII bytes by construction.
        let s = unsafe { core::str::from_utf8_unchecked(&s_bytes[..s_len]) };
        let p = unsafe { core::str::from_utf8_unchecked(&p_bytes[..p_len]) };

        let got = constant_time_starts_with(s, p);

        let mut expected = s_len >= p_len;
        if expected {
            for i in 0..p_len {
                if s_bytes[i] != p_bytes[i] {
                    expected = false;
                }
            }
        }
        assert!(got == expected);
    }

    #[kani::proof]
    #[kani::unwind(64)]
    fn extract_raw_key_suffix_and_stripped_length() {
        // Kani's Arbitrary does not cover Vec<u8>; use a fixed-size
        // array plus a bounded length. Restrict to ASCII inputs and
        // skip std's UTF-8 validation: symbolic Vec->String feeds
        // CBMC thousands of run_utf8_validation unwind iterations
        // (observed >2,200 and counting, no verdict), drowning the
        // property under test; `.iter().all()` over a symbolic-length
        // slice explodes the same way via iterator machinery
        // (observed >1,800). Build ASCII bytes by construction
        // (`% 128` per element, concrete loop bounds) instead. All
        // laza prefixes are ASCII and ASCII is a subset of UTF-8, so
        // ASCII inputs still cover the slicing/prefix logic.
        let mut bytes = [0u8; 24];
        for i in 0..24 {
            bytes[i] = kani::any::<u8>() % 128;
        }
        let len: usize = kani::any();
        kani::assume(len <= 24);
        // SAFETY: every byte in the slice is < 128 by construction,
        // hence the slice is valid UTF-8.
        let input = unsafe { std::str::from_utf8_unchecked(&bytes[..len]) };
        let out = extract_raw_key(input);
        // Result is always a suffix of the input (no panic, in bounds).
        // Byte-by-byte indexed comparison only: slice `==` lowers to
        // memcmp, whose symbolic-length loop CBMC unwinds for
        // thousands of iterations with no verdict (observed).
        assert!(out.len() <= input.len());
        let ob = out.as_bytes();
        let ib = input.as_bytes();
        for i in 0..out.len() {
            assert_eq!(ob[i], ib[ib.len() - ob.len() + i]);
        }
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
        let mut expected_len = ib.len();
        for idx in 0..prefixes.len() {
            let p = prefixes[idx].as_bytes();
            if ib.len() >= p.len() {
                let mut eq = true;
                for i in 0..p.len() {
                    if ib[i] != p[i] {
                        eq = false;
                    }
                }
                if eq {
                    expected_len = ib.len() - p.len();
                    break;
                }
            }
        }
        assert_eq!(out.len(), expected_len);
    }
}
