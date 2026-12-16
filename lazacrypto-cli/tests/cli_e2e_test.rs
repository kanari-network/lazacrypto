// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests driving the real `lazacrypto-cli` binary:
//! hashing (text/file), keygen-to-file → sign (via env source) →
//! verify round-trip incl. tamper exit codes, unknown-curve exit
//! code 2, and derive-seed agreement with the derive crate.

use std::process::{Command, Output};

use laza_crypto::{HashAlgorithm, hash_data_with_algorithm};
use lazacrypto_derive::{derive_mnemonic_seed, hex_encode};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lazacrypto-cli"))
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// Extract a simple `"name": "value"` JSON string field by prefix
/// search (our generated values contain no escapes or quotes).
fn json_field<'a>(text: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("field {name} missing in: {text}"));
    let rest = &text[start + needle.len()..];
    let end = rest.find('"').expect("closing quote");
    &rest[..end]
}

fn stdout_line<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("line {prefix} missing in: {text}"))
        .trim_start_matches(prefix)
        .trim()
}

#[test]
fn hash_text_and_file_match_core_digest() {
    let expected = hex_encode(&hash_data_with_algorithm(b"hello", HashAlgorithm::Sha3_256));

    let out = cli().args(["hash", "hello"]).output().unwrap();
    assert!(out.status.success(), "hash text failed: {}", stderr(&out));
    assert_eq!(stdout(&out), expected);

    let path =
        std::env::temp_dir().join(format!("lazacrypto-cli-e2e-{}-hash.txt", std::process::id()));
    std::fs::write(&path, b"hello").unwrap();
    let out = cli().args(["hash", "--file", path.to_string_lossy().as_ref()]).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(out.status.success(), "hash --file failed: {}", stderr(&out));
    assert_eq!(stdout(&out), expected);
}

#[test]
fn keygen_to_file_then_sign_verify_roundtrip_and_tamper_exit1() {
    let path =
        std::env::temp_dir().join(format!("lazacrypto-cli-e2e-{}-keygen.json", std::process::id()));
    let out = cli()
        .args(["keygen", "--curve", "K256", "--to-file", path.to_string_lossy().as_ref()])
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen failed: {}", stderr(&out));
    let tagged = stdout_line(&stdout(&out), "tagged_address:").to_string();

    let file_text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let private_key = json_field(&file_text, "private_key");
    assert!(private_key.starts_with("lazamacro"), "formatted private key expected");
    assert_eq!(json_field(&file_text, "curve"), "K256");

    // Sign via the env-var key source (argv stays clean of the secret).
    let signed = cli()
        .args([
            "sign",
            "--curve",
            "K256",
            "--private-key-env",
            "LAZACRYPTO_CLI_E2E_KEY",
            "hello",
            "world",
        ])
        .env("LAZACRYPTO_CLI_E2E_KEY", private_key)
        .output()
        .unwrap();
    assert!(signed.status.success(), "sign failed: {}", stderr(&signed));
    let signature = stdout(&signed);
    assert!(!signature.is_empty() && signature.bytes().all(|b| b.is_ascii_hexdigit()));

    let verified = cli()
        .args(["verify", "--address", &tagged, "--signature", &signature, "hello", "world"])
        .output()
        .unwrap();
    assert!(verified.status.success(), "verify failed: {}", stderr(&verified));
    assert!(stdout(&verified).contains("true"));

    // Tampered message: exit code 1 (invalid), not a usage error.
    let tampered = cli()
        .args(["verify", "--address", &tagged, "--signature", &signature, "hello", "worle"])
        .output()
        .unwrap();
    assert_eq!(tampered.status.code(), Some(1), "tampered verify must exit 1");
}

#[test]
fn keygen_unknown_curve_exits_2() {
    let out = cli().args(["keygen", "--curve", "Nope"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown curve"), "stderr: {}", stderr(&out));
}

#[test]
fn derive_seed_output_matches_derive_crate() {
    let seed: Vec<u8> = (0u8..64).collect();
    let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let out = cli()
        .args(["derive-seed", "--label", "K256", "--out-len", "32", &seed_hex])
        .output()
        .unwrap();
    assert!(out.status.success(), "derive-seed failed: {}", stderr(&out));
    let expected = hex_encode(&derive_mnemonic_seed(&seed, "K256", 32));
    assert_eq!(stdout(&out), expected);
}
