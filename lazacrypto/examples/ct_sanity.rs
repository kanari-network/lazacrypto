use std::hint::black_box;
use std::time::Instant;

use laza_crypto::keys::extract_raw_key;

/// Manual, non-gating timing sanity check (NOT a proof).
///
/// Run on the target OS/CPU/compiler you care about:
///   cargo run --release -p laza-crypto --example ct_sanity
///
/// This compares rough timing distributions for inputs that differ at early vs
/// late positions. It cannot prove constant-time behavior (noise, optimizer,
/// CPU state, upstream crates all apply). Use dedicated tools (ctgrind/valgrind,
/// dudect-style harnesses, target-specific audits) for stronger evidence.
fn main() {
    let base = format!("{}{}", "lazamacro", "11".repeat(32));
    let early = format!("{}{}", "lazamacro", "22".repeat(32));
    let mut late = "11".repeat(32);
    late.replace_range(62..64, "22");
    let late = format!("{}{}", "lazamacro", late);
    let no_match = "x".repeat(base.len());

    let cases = [
        ("match", base.as_str()),
        ("early-diff", early.as_str()),
        ("late-diff", late.as_str()),
        ("no-match", no_match.as_str()),
    ];

    for (name, input) in cases {
        // warmup
        for _ in 0..10_000 {
            black_box(extract_raw_key(black_box(input)));
        }
        let mut samples = [0u128; 21];
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..50_000 {
                black_box(extract_raw_key(black_box(input)));
            }
            *sample = start.elapsed().as_nanos();
        }
        samples.sort_unstable();
        let median = samples[samples.len() / 2];
        println!("{name:10} median_ns={median}");
    }

    eprintln!("note: manual sanity check only; not a constant-time proof");
}
