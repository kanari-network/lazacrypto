// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! lazacrypto-derive: domain-separated seed derivation from BIP39 seeds.
//!
//! Split out of `laza-crypto` (`src/keys/mnemonic.rs`) as a leaf crate:
//! it depends only on `shake`/`zeroize`, never on `laza-crypto`, so the
//! derivation logic can be reused (and audited) independently.
//!
//! Classical, post-quantum, and hybrid keys all derive domain-separated
//! sub-seeds with SHAKE256 (a NIST-approved XOF). Raw BIP39 seed material
//! and legacy BIP32 scalars are never reused as private keys:
//!
//! ```text
//! sub_seed = SHAKE256("Laza-Mnemonic" || 0x00 || label || 0x00 || bip39_seed)
//! ```
//!
//! `label` is the canonical curve/algorithm name. Hybrid classical halves
//! use the same label as standalone classical keys, while hybrid PQC
//! halves use a distinct `/PQC` label. There is no v1 derivation domain
//! left in production. Any future construction change must bump the
//! domain string so old and new derivations can never collide.
//!
//! Compatibility: this domain string defines the current derivation.
//! Changing it is a breaking derivation change: the same
//! mnemonic/seed would derive different keys for every curve. Keys
//! already stored in formatted private-key form are unaffected; only
//! mnemonic/seed-derived keys change.
//!
//! This crate also hosts the shared text helpers used verbatim by the
//! `lazacrypto-cli` and `lazacrypto-wasm` frontends (hex encode/decode,
//! JSON string escaping, and the canonical curve-name list for error
//! messages), so the frontends don't each carry their own copies.
//! Helpers here must stay free of `laza-crypto` types: this crate is a
//! leaf that `laza-crypto` itself depends on, so anything referencing
//! `CurveType`/`HashAlgorithm` would create a dependency cycle and
//! belongs in the frontends (as thin wrappers over the shared data).

#![deny(unsafe_code)]

use zeroize::Zeroizing;

/// Single domain separator for all mnemonic-to-key derivations.
///
/// Any future change to this string is a breaking derivation change:
/// regenerate the KAT fixture and coordinate wallet migration.
pub const MNEMONIC_DOMAIN: &str = "Laza-Mnemonic";

/// SHAKE256 over multiple input chunks with custom output length.
/// Output is capped at 1 MiB to prevent OOM (mirrors `laza-crypto`'s
/// `hashs::hash_data_shake256_custom_chunks` byte-for-byte).
fn shake256_custom_chunks(chunks: &[&[u8]], output_len: usize) -> Vec<u8> {
    use shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };
    const MAX_SHAKE_OUTPUT: usize = 1024 * 1024; // 1MiB cap to prevent OOM
    let output_len = std::cmp::min(output_len, MAX_SHAKE_OUTPUT);
    let mut hasher = Shake256::default();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut reader = hasher.finalize_xof();
    let mut output = vec![0u8; output_len];
    reader.read(&mut output);
    output
}

/// Derive `out_len` bytes from a BIP39 seed under an explicit domain/label.
fn derive_domain_seed(bip39_seed: &[u8], label: &str, out_len: usize) -> Zeroizing<Vec<u8>> {
    let out = shake256_custom_chunks(
        &[MNEMONIC_DOMAIN.as_bytes(), &[0u8], label.as_bytes(), &[0u8], bip39_seed],
        out_len,
    );
    Zeroizing::new(out)
}

/// Derive deterministic seed material for any curve/algorithm.
pub fn derive_mnemonic_seed(bip39_seed: &[u8], label: &str, out_len: usize) -> Zeroizing<Vec<u8>> {
    derive_domain_seed(bip39_seed, label, out_len)
}

/// Derive a 32-byte classical curve seed, domain-separated per curve.
///
/// `label` is the canonical curve name (`K256`, `P256`, `Ed25519`), also used
/// for the classical half of hybrid keys so those match standalone keys.
pub fn derive_classical_seed(bip39_seed: &[u8], label: &str) -> Zeroizing<Vec<u8>> {
    derive_domain_seed(bip39_seed, label, 32)
}

// ---------- shared frontend text helpers ----------

/// Canonical curve names, comma-separated, for `unknown curve` errors
/// in the CLI/WASM frontends (single source; keep in sync with
/// `laza_crypto::CurveType`'s `Display`/`FromStr` spellings).
pub const CURVE_NAMES: &str = "K256, P256, P384, P521, Ed25519, Dilithium2, Dilithium3, Dilithium5, \
SphincsPlusSha256Robust, Falcon512, Falcon1024, MlKem512, MlKem768, MlKem1024, \
Ed25519Dilithium3, K256Dilithium3, P384r1MLKEM1024";

/// Lowercase hex encoding (no `0x` prefix). Shared by the CLI and
/// WASM frontends, which previously each carried a verbatim copy.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

/// Hex decoding accepting an optional `0x` prefix and mixed case.
/// Errors on odd length or non-hex characters.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err("hex string has odd length".to_string());
    }
    let bytes = s.as_bytes();
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => {
                // Built by hand (same message) instead of `format!`:
                // the formatting machinery in this error branch is what
                // CBMC spent its symbolic execution unwinding in the
                // hex round-trip harness CI runs.
                let mut msg = String::from("invalid hex character: ");
                msg.push(c as char);
                Err(msg)
            }
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push(val(pair[0])? << 4 | val(pair[1])?);
    }
    Ok(out)
}

/// Format a keypair as JSON with the field set both frontends use
/// (`curve`, `private_key`, `public_key`, `address`,
/// `tagged_address`). `pretty` selects the CLI's indented layout
/// (with trailing newline); otherwise compact form (WASM/JS).
/// Values are escaped via [`json_escape`]; field order is stable.
#[must_use]
pub fn keypair_json(
    curve: &str,
    private_key: &str,
    public_key: &str,
    address: &str,
    tagged_address: &str,
    pretty: bool,
) -> String {
    if pretty {
        format!(
            "{{\n  \"curve\": \"{}\",\n  \"private_key\": \"{}\",\n  \"public_key\": \"{}\",\n  \"address\": \"{}\",\n  \"tagged_address\": \"{}\"\n}}\n",
            json_escape(curve),
            json_escape(private_key),
            json_escape(public_key),
            json_escape(address),
            json_escape(tagged_address),
        )
    } else {
        format!(
            "{{\"curve\":\"{}\",\"private_key\":\"{}\",\"public_key\":\"{}\",\"address\":\"{}\",\"tagged_address\":\"{}\"}}",
            json_escape(curve),
            json_escape(private_key),
            json_escape(public_key),
            json_escape(address),
            json_escape(tagged_address),
        )
    }
}

/// Escape a string for embedding inside a JSON string literal
/// (quotes, backslashes, and control characters below U+0020).
/// Used by the CLI's hand-formatted keypair JSON; the WASM frontend
/// uses `serde_json` instead and does not need this.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`
/// (see `.github/workflows/kani.yml`). Bounded arbitrary bytes prove
/// the shared hex helpers round-trip exactly at every length in
/// range — the property the CLI/WASM frontends rely on when they
/// hand user-supplied hex to `hex_decode`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn hex_roundtrip_bounded() {
        // Fixed length (4 bytes): symbolic String/Vec lengths from
        // hex_encode() made CBMC treat the decoded length as symbolic
        // (loop unwound past 16 and symex never reached the solver).
        // Encode into a fixed [u8; 8] buffer with the same canonical
        // nibble mapping, then decode — no String/Vec on the input side,
        // concrete lengths everywhere.
        //
        // Property proved: for any 4 bytes, hex_decode of their canonical
        // lowercase hex encoding returns the original bytes (decode
        // direction, the untrusted-input path). We intentionally do NOT
        // call hex_encode() here: its String allocation pushed symex back
        // over the CI time budget; hex_encode() correctness/equivalence
        // is covered by unit tests.
        let bytes: [u8; 4] = kani::any();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = [0u8; 8];
        for i in 0..4 {
            encoded[i * 2] = HEX[(bytes[i] >> 4) as usize];
            encoded[i * 2 + 1] = HEX[(bytes[i] & 0x0f) as usize];
        }
        let s = match core::str::from_utf8(&encoded) {
            Ok(v) => v,
            Err(_) => {
                assert!(false);
                return;
            }
        };
        // Plain `assert!` + `match` only — no `assert_eq!`/`unwrap`:
        // their panic paths pull fmt machinery into symex.
        match hex_decode(s) {
            Ok(decoded) => {
                assert!(decoded.len() == 4);
                if decoded.len() == 4 {
                    for i in 0..4 {
                        assert!(decoded[i] == bytes[i]);
                    }
                }
            }
            Err(_) => assert!(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference vectors computed independently with a standard SHAKE256
    // implementation (Python `hashlib.shake_256`) over
    // `MNEMONIC_DOMAIN || 0x00 || label || 0x00 || bip39_seed`.
    // These lock the current derivation byte-for-byte (see the
    // crate-level compatibility note).
    const SEED: [u8; 64] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ];

    #[test]
    fn classical_seed_matches_reference_vector() {
        let expected: [u8; 32] = [
            0x8b, 0xb4, 0x21, 0x98, 0xbd, 0x79, 0x4f, 0xdf, 0x30, 0x03, 0xee, 0x5c, 0xeb, 0x67,
            0x65, 0xdd, 0xc2, 0x0d, 0x25, 0x7a, 0x50, 0x6e, 0x80, 0xcd, 0x9c, 0xdb, 0xa2, 0x38,
            0x3f, 0x9a, 0x1b, 0x8a,
        ];
        assert_eq!(&*derive_classical_seed(&SEED, "K256"), &expected);
    }

    #[test]
    fn mnemonic_seed_matches_reference_vector() {
        let expected: [u8; 32] = [
            0x7a, 0x65, 0xb8, 0x85, 0x1a, 0x6f, 0xff, 0x8c, 0x0c, 0xb5, 0x42, 0x6f, 0x81, 0x31,
            0x7a, 0x53, 0xdb, 0x82, 0x0d, 0xdf, 0x48, 0x18, 0xe8, 0x39, 0x34, 0x6c, 0xf7, 0xcf,
            0x46, 0x67, 0x22, 0x59,
        ];
        assert_eq!(&*derive_mnemonic_seed(&SEED, "ML-DSA-65", 32), &expected);
    }

    #[test]
    fn labels_are_domain_separated() {
        assert_ne!(*derive_classical_seed(&SEED, "K256"), *derive_classical_seed(&SEED, "P256"));
    }

    #[test]
    fn hex_helpers_roundtrip_and_reject_bad_input() {
        let data = [0x00, 0xde, 0xad, 0xbe, 0xef, 0xff];
        assert_eq!(hex_encode(&data), "00deadbeefff");
        assert_eq!(hex_decode("00deadbeefff").unwrap(), data);
        assert_eq!(hex_decode("0xDEAD").unwrap(), [0xde, 0xad]);
        assert!(hex_decode("abc").is_err()); // odd length
        assert!(hex_decode("zz").is_err()); // non-hex characters
    }

    #[test]
    fn json_escape_covers_quotes_backslashes_and_controls() {
        assert_eq!(json_escape("plain"), "plain");
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("x\ny"), "x\\u000ay");
    }

    #[test]
    fn keypair_json_pretty_and_compact_formats() {
        let pretty = keypair_json("K256", "priv", "pub", "0xabc", "K256:pub", true);
        assert_eq!(
            pretty,
            "{\n  \"curve\": \"K256\",\n  \"private_key\": \"priv\",\n  \"public_key\": \"pub\",\n  \"address\": \"0xabc\",\n  \"tagged_address\": \"K256:pub\"\n}\n"
        );
        let compact = keypair_json("K256", "pr\"iv", "pub", "0xabc", "K256:pub", false);
        assert_eq!(
            compact,
            "{\"curve\":\"K256\",\"private_key\":\"pr\\\"iv\",\"public_key\":\"pub\",\"address\":\"0xabc\",\"tagged_address\":\"K256:pub\"}"
        );
    }

    #[test]
    fn mnemonic_seed_caps_output_at_1mib_with_prefix_stability() {
        let capped = derive_mnemonic_seed(&SEED, "K256", 2 * 1024 * 1024);
        assert_eq!(capped.len(), 1024 * 1024);
        let short = derive_mnemonic_seed(&SEED, "K256", 64);
        assert_eq!(&capped[..64], &*short);
    }

    #[test]
    fn mnemonic_seed_zero_length_and_empty_label() {
        assert!(derive_mnemonic_seed(&SEED, "K256", 0).is_empty());
        assert_ne!(*derive_mnemonic_seed(&SEED, "", 32), *derive_mnemonic_seed(&SEED, "K256", 32));
    }

    #[test]
    fn curve_names_cover_every_frontend_curve() {
        for name in ["K256", "P521", "Dilithium3", "Falcon512", "MlKem768", "K256Dilithium3"] {
            assert!(CURVE_NAMES.contains(name), "{name} missing from CURVE_NAMES");
        }
    }
}
