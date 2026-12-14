// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic mutation harness mirroring the libFuzzer targets in
//! `fuzz_targets/` — used where libFuzzer's ASan runtime is unavailable
//! (e.g. Windows/MSVC without `clang_rt.asan_dynamic_runtime_thunk`).
//! Seeds are mutated (bit flips, truncation, extension, splicing) with
//! a fixed-seed SplitMix64 stream and fed through the same entry
//! points; any panic is reported with the reproducing input in hex.
//!
//! Usage: `cargo run --release --manifest-path fuzz/Cargo.toml --bin mutate_check -- [iterations] [corpus_dir]`

use std::panic::{AssertUnwindSafe, catch_unwind};

use laza_crypto::keys::{
    CurveType, KeyPair, extract_raw_key, format_private_key, keypair_from_mnemonic,
    keypair_from_private_key,
};
use laza_crypto::signatures::{verify_signature, verify_signature_with_curve};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut SplitMix64, seed: &[u8]) -> Vec<u8> {
    let mut buf = seed.to_vec();
    match rng.below(5) {
        0 if !buf.is_empty() => {
            // bit flips
            for _ in 0..=rng.below(8) {
                let i = rng.below(buf.len());
                buf[i] ^= 1u8 << rng.below(8);
            }
        }
        1 if !buf.is_empty() => buf.truncate(rng.below(buf.len() + 1)),
        2 => {
            let extra = rng.below(64);
            buf.extend((0..extra).map(|_| rng.next() as u8));
        }
        3 if buf.len() >= 2 => {
            let a = rng.below(buf.len());
            let b = rng.below(buf.len());
            buf.swap(a, b);
        }
        _ if !buf.is_empty() => {
            let start = rng.below(buf.len());
            let len = rng.below(buf.len() - start + 1);
            for b in &mut buf[start..start + len] {
                *b = 0;
            }
        }
        _ => {}
    }
    buf
}

fn exercise_import(data: &[u8]) {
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
}

fn exercise_verify(data: &[u8]) {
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
}

fn exercise_extract(data: &[u8]) {
    let s = String::from_utf8_lossy(&data[..data.len().min(16384)]);
    let raw = extract_raw_key(&s);
    let _ = extract_raw_key(&format_private_key(raw));
    let _ = KeyPair::parse_tagged_address(&s);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations: usize = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(20_000);
    let corpus_dir = args.get(2).map(String::as_str).unwrap_or("fuzz/corpus");

    // (target-name, seed-bytes)
    let mut seeds: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for target in ["fuzz_import", "fuzz_verify", "fuzz_extract"] {
        let dir = format!("{corpus_dir}/{target}");
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    let name: &'static str = match target {
                        "fuzz_import" => "fuzz_import",
                        "fuzz_verify" => "fuzz_verify",
                        _ => "fuzz_extract",
                    };
                    seeds.push((name, bytes));
                }
            }
        }
    }
    assert!(!seeds.is_empty(), "no seed corpus found under {corpus_dir}");
    println!("loaded {} seeds from {corpus_dir}", seeds.len());

    let mut rng = SplitMix64(0xA0D17_5EED_2026);
    for i in 0..iterations {
        let (target, seed) = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed);
        let result = catch_unwind(AssertUnwindSafe(|| match *target {
            "fuzz_import" => exercise_import(&input),
            "fuzz_verify" => exercise_verify(&input),
            _ => exercise_extract(&input),
        }));
        if result.is_err() {
            eprintln!("PANIC on iteration {i} target={target}");
            eprintln!("input ({} bytes): {}", input.len(), hex(&input[..input.len().min(512)]));
            std::process::exit(1);
        }
        if (i + 1) % 5000 == 0 {
            println!("... {:>6} iterations ok", i + 1);
        }
    }
    println!("OK: {iterations} mutated inputs exercised, 0 panics");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
