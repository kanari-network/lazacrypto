// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! lazacrypto-cli: command-line interface for `laza-crypto` (+ `lazacrypto-derive`),
//! built with `clap` (derive API).
//!
//! Exit codes: 0 = success (for `verify`: signature valid), 1 = `verify`
//! found the signature invalid, 2 = usage or runtime error (clap itself
//! also exits 2 on argument errors, 0 on `--help`/`--version`).

use std::io::Read;
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Parser, Subcommand};

use laza_crypto::keys::{
    CurveType, KeyPair, generate_keypair, generate_mnemonic, keypair_from_mnemonic,
    keypair_from_private_key,
};
use laza_crypto::signatures::{sign_message, verify_signature};
use laza_crypto::{HashAlgorithm, hash_data, hash_data_with_algorithm};

/// CLI for laza-crypto / lazacrypto-derive.
#[derive(Parser, Debug)]
#[command(name = "lazacrypto-cli", version, about, long_about = None,
          subcommand_required = true, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Hash text (or file bytes with --file; --file - reads stdin).
    /// Prints the digest as hex.
    Hash {
        /// Text to hash (joined with spaces). Ignored when --file is set.
        #[arg(value_name = "TEXT")]
        text: Vec<String>,
        /// Read input bytes from this file instead of TEXT.
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Hash algorithm: sha2-224, sha2-256, sha2-384, sha2-512,
        /// sha2-512/224, sha2-512/256, sha3-256 (default), sha3-512,
        /// keccak256, keccak384, keccak512, blake2b, blake2s, blake3,
        /// ripemd160, shake128, shake256 (case-insensitive).
        #[arg(long, value_name = "NAME")]
        algo: Option<String>,
    },
    /// Generate a random keypair and print it.
    Keygen {
        /// Curve/algorithm name (see --help of the binary for the list).
        #[arg(long, value_name = "NAME", default_value = "K256")]
        curve: String,
        /// Write the keypair JSON (incl. private key) to this file
        /// instead of printing the private key to stdout.
        #[arg(long = "to-file", value_name = "PATH")]
        to_file: Option<String>,
    },
    /// Generate a new BIP39 mnemonic phrase.
    Mnemonic {
        /// Word count: 12 (default) or 24.
        #[arg(long, value_name = "N", default_value_t = 12)]
        words: usize,
    },
    /// Derive a keypair from a mnemonic phrase.
    FromMnemonic {
        /// Curve/algorithm name.
        #[arg(long, value_name = "NAME", default_value = "K256")]
        curve: String,
        /// Mnemonic words (quote the phrase, or pass words separately).
        #[arg(value_name = "WORDS", required = true, num_args = 1..)]
        words: Vec<String>,
    },
    /// Derive address + tagged address from a private key.
    Address {
        /// Curve/algorithm name.
        #[arg(long, value_name = "NAME", default_value = "K256")]
        curve: String,
        /// Private key (with or without its laza prefix). Prefer
        /// --private-key-env or --private-key-file: argv is visible in
        /// process listings and shell history.
        #[arg(value_name = "PRIVATE_KEY", conflicts_with_all = ["private_key_env", "private_key_file"])]
        private_key: Option<String>,
        /// Read the private key from this environment variable.
        #[arg(long = "private-key-env", value_name = "VAR")]
        private_key_env: Option<String>,
        /// Read the private key from this file.
        #[arg(long = "private-key-file", value_name = "PATH")]
        private_key_file: Option<String>,
    },
    /// Sign a message; prints the signature as hex.
    Sign {
        /// Curve/algorithm name.
        #[arg(long, value_name = "NAME", default_value = "K256")]
        curve: String,
        /// Private key (with or without its laza prefix). Prefer
        /// --private-key-env or --private-key-file: argv is visible in
        /// process listings and shell history.
        #[arg(long = "private-key", value_name = "KEY", conflicts_with_all = ["private_key_env", "private_key_file"])]
        private_key: Option<String>,
        /// Read the private key from this environment variable.
        #[arg(long = "private-key-env", value_name = "VAR", conflicts_with = "private_key_file")]
        private_key_env: Option<String>,
        /// Read the private key from this file.
        #[arg(long = "private-key-file", value_name = "PATH")]
        private_key_file: Option<String>,
        /// Read the message from this file instead of positional args.
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Message text (joined with spaces).
        #[arg(value_name = "MESSAGE")]
        message: Vec<String>,
    },
    /// Verify a signature against a tagged address (e.g. K256:0x...).
    /// Prints true/false; exit 0 = valid, 1 = invalid.
    Verify {
        /// Tagged address, e.g. K256:0x...
        #[arg(long, value_name = "ADDRESS", required = true)]
        address: String,
        /// Signature as hex.
        #[arg(long, value_name = "HEX", required = true)]
        signature: String,
        /// Read the message from this file instead of positional args.
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Message text (joined with spaces).
        #[arg(value_name = "MESSAGE")]
        message: Vec<String>,
    },
    /// Domain-separated sub-seed derivation from lazacrypto-derive
    /// (SHAKE256, domain `Laza-Mnemonic`). Prints hex.
    DeriveSeed {
        /// Derivation label, e.g. K256 or ML-DSA-65.
        #[arg(long, value_name = "LABEL", required = true)]
        label: String,
        /// Output length in bytes.
        #[arg(long = "out-len", value_name = "N", default_value_t = 32)]
        out_len: usize,
        /// BIP39 seed as hex (typically 64 bytes).
        #[arg(value_name = "SEED_HEX")]
        seed_hex: String,
    },
}

// ---------- helpers ----------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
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
            _ => Err(format!("invalid hex character: {}", c as char)),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push(val(pair[0])? << 4 | val(pair[1])?);
    }
    Ok(out)
}

const CURVES_HELP: &str = "K256, P256, P384, P521, Ed25519, Dilithium2, Dilithium3, Dilithium5, \
SphincsPlusSha256Robust, Falcon512, Falcon1024, MlKem512, MlKem768, MlKem1024, \
Ed25519Dilithium3, K256Dilithium3";

fn parse_curve(name: &str) -> Result<CurveType, String> {
    CurveType::from_str(name).map_err(|_| format!("unknown curve '{name}' (valid: {CURVES_HELP})"))
}

fn parse_algo(name: &str) -> Result<HashAlgorithm, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "sha2-224" => HashAlgorithm::Sha2_224,
        "sha2-256" => HashAlgorithm::Sha2_256,
        "sha2-384" => HashAlgorithm::Sha2_384,
        "sha2-512" => HashAlgorithm::Sha2_512,
        "sha2-512/224" => HashAlgorithm::Sha2_512_224,
        "sha2-512/256" => HashAlgorithm::Sha2_512_256,
        "sha3-256" => HashAlgorithm::Sha3_256,
        "sha3-512" => HashAlgorithm::Sha3_512,
        "keccak256" => HashAlgorithm::Keccak256,
        "keccak384" => HashAlgorithm::Keccak384,
        "keccak512" => HashAlgorithm::Keccak512,
        "blake2b" => HashAlgorithm::Blake2b,
        "blake2s" => HashAlgorithm::Blake2s,
        "blake3" => HashAlgorithm::Blake3,
        "ripemd160" => HashAlgorithm::Ripemd160,
        "shake128" => HashAlgorithm::Shake128,
        "shake256" => HashAlgorithm::Shake256,
        other => return Err(format!("unknown hash algorithm '{other}' (see --help)")),
    })
}

/// Input bytes from `--file` ('-' = stdin) or joined positional words.
fn read_input(file: &Option<String>, words: &[String]) -> Result<Vec<u8>, String> {
    match file {
        Some(path) if path == "-" => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).map_err(|e| format!("reading stdin: {e}"))?;
            Ok(buf)
        }
        Some(path) => std::fs::read(path).map_err(|e| format!("reading {path}: {e}")),
        None => Ok(words.join(" ").into_bytes()),
    }
}

fn require_message(file: &Option<String>, words: &[String]) -> Result<Vec<u8>, String> {
    let data = read_input(file, words)?;
    if data.is_empty() && file.is_none() {
        return Err("missing message".to_string());
    }
    Ok(data)
}

/// Resolve the private key from exactly one source: direct value,
/// environment variable, or file. Prefer env/file sources — a key
/// passed via argv is visible in process listings and shell history.
fn resolve_private_key(
    direct: Option<String>,
    env: Option<String>,
    file: Option<String>,
) -> Result<String, String> {
    let mut sources = 0usize;
    let mut value: Option<String> = None;
    if let Some(k) = direct {
        sources += 1;
        value = Some(k);
    }
    if let Some(var) = env {
        sources += 1;
        value = Some(
            std::env::var(&var).map_err(|_| format!("environment variable {var} is not set"))?,
        );
    }
    if let Some(path) = file {
        sources += 1;
        value = Some(std::fs::read_to_string(&path).map_err(|e| format!("reading {path}: {e}"))?);
    }
    if sources != 1 {
        return Err("specify exactly one private-key source: <private-key>, \
             --private-key-env VAR, or --private-key-file PATH"
            .to_string());
    }
    Ok(value.unwrap_or_default().trim().to_string())
}

fn json_escape(s: &str) -> String {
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

fn print_keypair(kp: &KeyPair) {
    println!("curve:          {}", kp.curve_type);
    println!("private_key:    {}", *kp.private_key);
    println!("public_key:     {}", kp.public_key);
    println!("address:        {}", kp.address);
    println!("tagged_address: {}", kp.tagged_address());
    eprintln!(
        "warning: private key printed above — treat it as secret; \
         avoid shell history, logs, and plaintext storage"
    );
}

// ---------- commands ----------

fn cmd_hash(
    text: Vec<String>,
    file: Option<String>,
    algo: Option<String>,
) -> Result<ExitCode, String> {
    let data = read_input(&file, &text)?;
    if data.is_empty() && file.is_none() {
        return Err("missing text to hash (or use --file)".to_string());
    }
    let digest = match &algo {
        Some(name) => hash_data_with_algorithm(&data, parse_algo(name)?),
        None => hash_data(&data),
    };
    println!("{}", hex_encode(&digest));
    Ok(ExitCode::SUCCESS)
}

fn cmd_keygen(curve: String, to_file: Option<String>) -> Result<ExitCode, String> {
    let kp = generate_keypair(parse_curve(&curve)?).map_err(|e| e.to_string())?;
    if let Some(path) = to_file {
        let json = format!(
            "{{\n  \"curve\": \"{}\",\n  \"private_key\": \"{}\",\n  \"public_key\": \"{}\",\n  \"address\": \"{}\",\n  \"tagged_address\": \"{}\"\n}}\n",
            json_escape(&kp.curve_type.to_string()),
            json_escape(&kp.private_key),
            json_escape(&kp.public_key),
            json_escape(&kp.address),
            json_escape(&kp.tagged_address()),
        );
        // Create with 0600 from the start on Unix (no window where the
        // secret-bearing file exists with default permissions).
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|e| format!("writing {path}: {e}"))?;
        use std::io::Write as _;
        file.write_all(json.as_bytes()).map_err(|e| format!("writing {path}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        println!("curve:          {}", kp.curve_type);
        println!("public_key:     {}", kp.public_key);
        println!("address:        {}", kp.address);
        println!("tagged_address: {}", kp.tagged_address());
        eprintln!("private key written to {path} — keep it secret and store it securely");
        return Ok(ExitCode::SUCCESS);
    }
    print_keypair(&kp);
    Ok(ExitCode::SUCCESS)
}

fn cmd_mnemonic(words: usize) -> Result<ExitCode, String> {
    println!("{}", generate_mnemonic(words).map_err(|e| e.to_string())?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_from_mnemonic(curve: String, words: Vec<String>) -> Result<ExitCode, String> {
    let phrase = words.join(" ");
    let kp = keypair_from_mnemonic(&phrase, parse_curve(&curve)?).map_err(|e| e.to_string())?;
    print_keypair(&kp);
    Ok(ExitCode::SUCCESS)
}

fn cmd_address(
    curve: String,
    private_key: Option<String>,
    private_key_env: Option<String>,
    private_key_file: Option<String>,
) -> Result<ExitCode, String> {
    let private_key = resolve_private_key(private_key, private_key_env, private_key_file)?;
    let kp = keypair_from_private_key(private_key.trim(), parse_curve(&curve)?)
        .map_err(|e| e.to_string())?;
    println!("curve:          {}", kp.curve_type);
    println!("public_key:     {}", kp.public_key);
    println!("address:        {}", kp.address);
    println!("tagged_address: {}", kp.tagged_address());
    Ok(ExitCode::SUCCESS)
}

fn cmd_sign(
    curve: String,
    private_key: Option<String>,
    private_key_env: Option<String>,
    private_key_file: Option<String>,
    file: Option<String>,
    message: Vec<String>,
) -> Result<ExitCode, String> {
    let private_key = resolve_private_key(private_key, private_key_env, private_key_file)?;
    let data = require_message(&file, &message)?;
    let sig =
        sign_message(private_key.trim(), &data, parse_curve(&curve)?).map_err(|e| e.to_string())?;
    println!("{}", hex_encode(&sig));
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(
    address: String,
    signature: String,
    file: Option<String>,
    message: Vec<String>,
) -> Result<ExitCode, String> {
    let data = require_message(&file, &message)?;
    let sig = hex_decode(signature.trim())?;
    match verify_signature(address.trim(), &data, &sig).map_err(|e| e.to_string())? {
        true => {
            println!("true");
            Ok(ExitCode::SUCCESS)
        }
        false => {
            println!("false");
            Ok(ExitCode::from(1))
        }
    }
}

fn cmd_derive_seed(label: String, out_len: usize, seed_hex: String) -> Result<ExitCode, String> {
    let seed = hex_decode(seed_hex.trim())?;
    let derived = lazacrypto_derive::derive_mnemonic_seed(&seed, &label, out_len);
    println!("{}", hex_encode(&derived));
    Ok(ExitCode::SUCCESS)
}

// ---------- entry point ----------

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Hash { text, file, algo } => cmd_hash(text, file, algo),
        Command::Keygen { curve, to_file } => cmd_keygen(curve, to_file),
        Command::Mnemonic { words } => cmd_mnemonic(words),
        Command::FromMnemonic { curve, words } => cmd_from_mnemonic(curve, words),
        Command::Address { curve, private_key, private_key_env, private_key_file } => {
            cmd_address(curve, private_key, private_key_env, private_key_file)
        }
        Command::Sign { curve, private_key, private_key_env, private_key_file, file, message } => {
            cmd_sign(curve, private_key, private_key_env, private_key_file, file, message)
        }
        Command::Verify { address, signature, file, message } => {
            cmd_verify(address, signature, file, message)
        }
        Command::DeriveSeed { label, out_len, seed_hex } => {
            cmd_derive_seed(label, out_len, seed_hex)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn hex_roundtrip() {
        let data = [0x00u8, 0xde, 0xad, 0xbe, 0xef, 0xff];
        assert_eq!(hex_encode(&data), "00deadbeefff");
        assert_eq!(hex_decode("00deadbeefff").unwrap(), data);
        assert_eq!(hex_decode("0xDEAD").unwrap(), [0xde, 0xad]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn algo_names_case_insensitive() {
        assert_eq!(parse_algo("SHA3-256").unwrap(), HashAlgorithm::Sha3_256);
        assert_eq!(parse_algo("blake3").unwrap(), HashAlgorithm::Blake3);
        assert!(parse_algo("md5").is_err());
    }

    #[test]
    fn clap_parses_subcommands_and_flags() {
        // --flag=value and --flag value forms, subcommand defaults.
        let cli = Cli::try_parse_from([
            "lazacrypto-cli",
            "sign",
            "--curve=K256",
            "--private-key",
            "abc",
            "hello",
            "world",
        ])
        .unwrap();
        match cli.command {
            Command::Sign {
                curve,
                private_key,
                private_key_env,
                private_key_file,
                file,
                message,
            } => {
                assert_eq!(curve, "K256");
                assert_eq!(private_key.as_deref(), Some("abc"));
                assert!(private_key_env.is_none());
                assert!(private_key_file.is_none());
                assert!(file.is_none());
                assert_eq!(message, ["hello", "world"]);
            }
            other => panic!("expected Sign, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["lazacrypto-cli", "keygen"]).unwrap();
        match cli.command {
            Command::Keygen { curve, to_file } => {
                assert_eq!(curve, "K256");
                assert!(to_file.is_none());
            }
            other => panic!("expected Keygen, got {other:?}"),
        }
    }

    #[test]
    fn clap_rejects_conflicting_key_sources_and_no_subcommand() {
        // Two private-key sources at once => clap error, exit code 2.
        let err = Cli::try_parse_from([
            "lazacrypto-cli",
            "sign",
            "--private-key",
            "abc",
            "--private-key-env",
            "MY_KEY",
            "hello",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        // No subcommand => help requested (arg_required_else_help), exit 2.
        let err = Cli::try_parse_from(["lazacrypto-cli"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        // No key source at all parses, but resolution fails (exit 2 at runtime).
        assert!(resolve_private_key(None, None, None).is_err());
    }

    #[test]
    fn resolve_private_key_sources() {
        // Direct value (trimmed).
        assert_eq!(resolve_private_key(Some("  abc  ".to_string()), None, None).unwrap(), "abc");

        // File source (trimmed, trailing newline ignored).
        let path =
            std::env::temp_dir().join(format!("lazacrypto-cli-test-{}.key", std::process::id()));
        std::fs::write(&path, "filekey\n").unwrap();
        let from_file = resolve_private_key(None, None, Some(path.to_string_lossy().into_owned()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(from_file.unwrap(), "filekey");

        // Env source.
        // SAFETY: this test is the only writer of this uniquely named
        // variable and removes it before finishing.
        unsafe { std::env::set_var("LAZACRYPTO_CLI_TEST_KEY", "envkey") };
        let from_env = resolve_private_key(None, Some("LAZACRYPTO_CLI_TEST_KEY".to_string()), None);
        unsafe { std::env::remove_var("LAZACRYPTO_CLI_TEST_KEY") };
        assert_eq!(from_env.unwrap(), "envkey");

        // Missing env var is an error, as are zero or multiple sources.
        assert!(
            resolve_private_key(None, Some("LAZACRYPTO_CLI_TEST_MISSING".to_string()), None)
                .is_err()
        );
        assert!(
            resolve_private_key(
                Some("a".to_string()),
                Some("LAZACRYPTO_CLI_TEST_MISSING".to_string()),
                None
            )
            .is_err()
        );
    }

    // The secret-bearing key file must be created owner-only (0600)
    // on Unix — no window with default permissions. cfg(unix) only:
    // on Windows this path compiles to a plain create/write.
    #[cfg(unix)]
    #[test]
    fn keygen_to_file_is_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let path =
            std::env::temp_dir().join(format!("lazacrypto-cli-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let result = cmd_keygen("K256".to_string(), Some(path.to_string_lossy().into_owned()));
        let mode = std::fs::metadata(&path).map(|m| m.permissions().mode() & 0o777);
        let _ = std::fs::remove_file(&path);
        assert!(result.is_ok());
        assert_eq!(mode.unwrap(), 0o600);
    }
}
