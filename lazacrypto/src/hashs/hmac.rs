// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! HMAC (RFC 2104) and HKDF (RFC 5869) over the hash algorithms in
//! this crate.
//!
//! Quantum note: HMAC/HKDF security rests on the underlying hash
//! function's preimage resistance, so Grover's algorithm only halves
//! the effective security level (SHA-256 → ~128-bit post-quantum,
//! SHA-512 → ~256-bit). Prefer SHA-512-family hashes for secrets that
//! must stay secret for decades.
//!
//! SHAKE128/SHAKE256 are XOFs, not fixed-size digests, and are
//! rejected here: HMAC is defined over fixed-output hash functions.

use thiserror::Error;
#[cfg(kani)]
use zeroize::Zeroize;
#[cfg(not(kani))]
use zeroize::{Zeroize, Zeroizing};

use super::{HashAlgorithm, hash_data_with_algorithm, hash_data_with_algorithm_chunks};

/// Secret byte buffer. Uses `Zeroizing` in normal builds; plain `Vec<u8>` under
/// Kani because `zeroize`'s inline-asm optimization barrier is not supported.
#[cfg(not(kani))]
pub type SecretBytes = Zeroizing<Vec<u8>>;
#[cfg(kani)]
pub type SecretBytes = Vec<u8>;

fn secret_bytes(v: Vec<u8>) -> SecretBytes {
    #[cfg(not(kani))]
    {
        Zeroizing::new(v)
    }
    #[cfg(kani)]
    {
        v
    }
}

/// Errors from HMAC/HKDF operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HmacError {
    /// This hash algorithm has no fixed block/digest size for HMAC.
    #[error("algorithm {0:?} is not supported for HMAC (XOF output)")]
    UnsupportedAlgorithm(HashAlgorithm),
    /// HKDF output length exceeds `255 * HashLen`.
    #[error("HKDF output length {requested} exceeds maximum {max}")]
    OutputTooLong {
        /// Requested output length in bytes.
        requested: usize,
        /// Maximum allowed output length in bytes.
        max: usize,
    },
    /// HKDF-Expand PRK length differs from the hash output length.
    #[error("HKDF PRK length {actual} does not match hash length {expected}")]
    InvalidPrkLength {
        /// Required PRK length (hash output length).
        expected: usize,
        /// Actual PRK length supplied.
        actual: usize,
    },
}

/// Block size (in bytes) of the HMAC construction for `algo`, or `None`
/// for XOF algorithms that cannot be used with HMAC.
fn block_size(algo: HashAlgorithm) -> Option<usize> {
    Some(match algo {
        HashAlgorithm::Sha2_224 | HashAlgorithm::Sha2_256 => 64,
        HashAlgorithm::Sha2_384
        | HashAlgorithm::Sha2_512
        | HashAlgorithm::Sha2_512_224
        | HashAlgorithm::Sha2_512_256 => 128,
        HashAlgorithm::Sha3_256 | HashAlgorithm::Keccak256 => 136,
        HashAlgorithm::Keccak384 => 104,
        HashAlgorithm::Sha3_512 | HashAlgorithm::Keccak512 => 72,
        HashAlgorithm::Blake2b => 128,
        HashAlgorithm::Blake2s | HashAlgorithm::Blake3 | HashAlgorithm::Ripemd160 => 64,
        HashAlgorithm::Shake128 | HashAlgorithm::Shake256 => return None,
    })
}

fn hash_len(algo: HashAlgorithm) -> usize {
    match algo {
        HashAlgorithm::Sha2_224 | HashAlgorithm::Sha2_512_224 => 28,
        HashAlgorithm::Sha2_256
        | HashAlgorithm::Sha2_512_256
        | HashAlgorithm::Sha3_256
        | HashAlgorithm::Keccak256
        | HashAlgorithm::Blake2s
        | HashAlgorithm::Blake3 => 32,
        HashAlgorithm::Sha2_384 | HashAlgorithm::Keccak384 => 48,
        HashAlgorithm::Sha2_512
        | HashAlgorithm::Sha3_512
        | HashAlgorithm::Keccak512
        | HashAlgorithm::Blake2b => 64,
        HashAlgorithm::Ripemd160 => 20,
        HashAlgorithm::Shake128 | HashAlgorithm::Shake256 => 32,
    }
}

/// HMAC core for a supported algorithm with known block size.
fn hmac_bytes(key: &[u8], message_chunks: &[&[u8]], algo: HashAlgorithm, block: usize) -> Vec<u8> {
    // Normalize key: hash if longer than the block, zero-pad if shorter.
    let mut key_block = vec![0u8; block];
    if key.len() > block {
        let hashed = hash_data_with_algorithm(key, algo);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = key_block.clone();
    for b in &mut ipad {
        *b ^= 0x36;
    }
    let mut opad = key_block;
    for b in &mut opad {
        *b ^= 0x5c;
    }

    let mut inner_chunks: Vec<&[u8]> = Vec::with_capacity(message_chunks.len() + 1);
    inner_chunks.push(ipad.as_slice());
    inner_chunks.extend_from_slice(message_chunks);
    let inner_hash = hash_data_with_algorithm_chunks(&inner_chunks, algo);
    ipad.zeroize();

    let out = hash_data_with_algorithm_chunks(&[opad.as_slice(), inner_hash.as_slice()], algo);
    opad.zeroize();
    out
}

/// Compute HMAC of `message` under `key` with the given hash algorithm.
pub fn hmac_with_algorithm(
    key: &[u8],
    message: &[u8],
    algo: HashAlgorithm,
) -> Result<Vec<u8>, HmacError> {
    match block_size(algo) {
        Some(block) => Ok(hmac_bytes(key, &[message], algo, block)),
        None => Err(HmacError::UnsupportedAlgorithm(algo)),
    }
}

/// HMAC-SHA-224 (RFC 2104 over SHA-224).
#[must_use]
pub fn hmac_sha2_224(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_224, 64)
}

/// HMAC-SHA-256.
#[must_use]
pub fn hmac_sha2_256(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_256, 64)
}

/// HMAC-SHA-384.
#[must_use]
pub fn hmac_sha2_384(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_384, 128)
}

/// HMAC-SHA-512.
#[must_use]
pub fn hmac_sha2_512(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_512, 128)
}

/// HMAC-SHA-512/224.
#[must_use]
pub fn hmac_sha2_512_224(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_512_224, 128)
}

/// HMAC-SHA-512/256.
#[must_use]
pub fn hmac_sha2_512_256(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha2_512_256, 128)
}

/// HMAC-SHA3-256.
#[must_use]
pub fn hmac_sha3_256(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha3_256, 136)
}

/// HMAC-SHA3-512.
#[must_use]
pub fn hmac_sha3_512(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_bytes(key, &[message], HashAlgorithm::Sha3_512, 72)
}

/// HKDF-Extract (RFC 5869 §2.2): PRK = HMAC(salt, IKM), with a zero
/// salt of hash-length bytes when `salt` is `None`.
pub fn hkdf_extract(
    salt: Option<&[u8]>,
    ikm: &[u8],
    algo: HashAlgorithm,
) -> Result<SecretBytes, HmacError> {
    let zeros;
    let salt_bytes: &[u8] = match salt {
        Some(s) => s,
        None => {
            zeros = vec![0u8; hash_len(algo)];
            &zeros
        }
    };
    Ok(secret_bytes(hmac_with_algorithm(salt_bytes, ikm, algo)?))
}

/// HKDF-Expand (RFC 5869 §2.3). `prk` must be exactly the hash output
/// length; `out_len` must not exceed `255 * HashLen`.
pub fn hkdf_expand(
    prk: &[u8],
    info: &[u8],
    out_len: usize,
    algo: HashAlgorithm,
) -> Result<SecretBytes, HmacError> {
    let len = hash_len(algo);
    if prk.len() != len {
        return Err(HmacError::InvalidPrkLength { expected: len, actual: prk.len() });
    }
    let max = 255 * len;
    if out_len > max {
        return Err(HmacError::OutputTooLong { requested: out_len, max });
    }
    let block = block_size(algo).ok_or(HmacError::UnsupportedAlgorithm(algo))?;

    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut chunks: Vec<&[u8]> = Vec::with_capacity(3);
        if !t.is_empty() {
            chunks.push(t.as_slice());
        }
        chunks.push(info);
        chunks.push(std::slice::from_ref(&counter));
        t = hmac_bytes(prk, &chunks, algo, block);
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    Ok(secret_bytes(okm))
}

/// HKDF-Extract + HKDF-Expand (RFC 5869): derive `out_len` bytes of
/// key material from input keying material `ikm`.
pub fn hkdf(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
    algo: HashAlgorithm,
) -> Result<SecretBytes, HmacError> {
    let prk = hkdf_extract(salt, ikm, algo)?;
    hkdf_expand(&prk, info, out_len, algo)
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`.
/// Bounded arbitrary inputs prove the HKDF-Expand output-length
/// contract never panics: success yields exactly `out_len` bytes,
/// oversized requests error before any allocation-proportional work.
/// The hash itself is stubbed (`#[kani::stub]`, requires
/// `-Z stubbing` on the cargo-kani command line): the length
/// contract depends only on each HMAC block being exactly
/// `hash_len(algo)` bytes, never on hash values, while symbolic
/// SHA-256 is what made CBMC explode. Real HMAC correctness remains
/// covered by the RFC-vector unit tests below.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Stub for `hmac_bytes`: nondeterministic output of the correct
    /// length for the algorithm, nothing more (see module docs).
    /// No per-byte loop: CBMC eagerly unwinds the expand loop to its
    /// bound and re-unwinds this loop per call, multiplying the
    /// formula for no benefit (observed in CI).
    fn mock_hmac_bytes(
        _key: &[u8],
        _message_chunks: &[&[u8]],
        algo: HashAlgorithm,
        _block: usize,
    ) -> Vec<u8> {
        match algo {
            HashAlgorithm::Sha2_256 => kani::any::<[u8; 32]>().to_vec(),
            _ => vec![0u8; hash_len(algo)],
        }
    }

    #[kani::proof]
    #[kani::unwind(40)]
    #[kani::stub(hmac_bytes, mock_hmac_bytes)]
    fn hkdf_expand_length_contract() {
        // Kani's Arbitrary does not cover Vec<u8>; fixed-size arrays
        // plus bounded lengths give the same bounded search space.
        //
        // The success path uses a concrete out_len of exactly one
        // block: with symbolic out_len <= 128, CBMC still eagerly
        // unwound the expand loop to its bound (observed iteration
        // 41+ and counting, each unrolled iteration re-modeling Vec
        // allocation paths), even though the loop semantically runs
        // at most 4 times. A concrete length makes the loop exit
        // condition concrete after one iteration. Multi-block
        // expansion (out_len > HashLen) is covered by the RFC-vector
        // unit tests; the oversized-error guard is proved here with
        // symbolic out_len past the 255*HashLen ceiling, which
        // returns before the loop/allocation entirely.
        let prk: [u8; 32] = kani::any(); // SHA-256 output length
        let info_bytes: [u8; 8] = kani::any();
        let info_len: usize = kani::any();
        kani::assume(info_len <= 8);
        match kani::any::<u8>() % 2 {
            0 => {
                let okm = hkdf_expand(&prk, &info_bytes[..info_len], 32, HashAlgorithm::Sha2_256)
                    .unwrap();
                assert_eq!(okm.len(), 32);
            }
            _ => {
                let out_len: usize = kani::any();
                kani::assume(out_len > 255 * 32);
                assert!(matches!(
                    hkdf_expand(&prk, &info_bytes[..info_len], out_len, HashAlgorithm::Sha2_256),
                    Err(HmacError::OutputTooLong { .. })
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Expected values: RFC 4231 cases cross-checked against Python's
    // stdlib `hmac`/`hashlib` for the exact inputs used here.
    #[test]
    fn rfc4231_sha256_cases() {
        // Test Case 1
        assert_eq!(
            hex(&hmac_sha2_256(&[0x0bu8; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hex(&hmac_sha2_256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        assert_eq!(
            hex(&hmac_sha2_256(&[0xaau8; 20], &[0xddu8; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 6 (key larger than block size: hashed first)
        assert_eq!(
            hex(&hmac_sha2_256(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7 (larger key and larger data)
        assert_eq!(
            hex(&hmac_sha2_256(
                &[0xaau8; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn rfc4231_sha512_case1() {
        assert_eq!(
            hex(&hmac_sha2_512(&[0x0bu8; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    #[test]
    fn other_hash_families_case1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        assert_eq!(
            hex(&hmac_with_algorithm(&key, msg, HashAlgorithm::Sha3_256).unwrap()),
            "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb"
        );
        assert_eq!(
            hex(&hmac_with_algorithm(&key, msg, HashAlgorithm::Sha2_512_224).unwrap()),
            "b244ba01307c0e7a8ccaad13b1067a4cf6b961fe0c6a20bda3d92039"
        );
        assert_eq!(
            hex(&hmac_with_algorithm(&key, msg, HashAlgorithm::Blake2b).unwrap()),
            "358a6a184924894fc34bee5680eedf57d84a37bb38832f288e3b27dc63a98cc8c91e76da476b508bc6b2d408a248857452906e4a20b48c6b4b55d2df0fe1dd24"
        );
        assert_eq!(
            hex(&hmac_sha2_512_256(&key, msg)),
            "9f9126c3d9c3c330d760425ca8a217e31feae31bfe70196ff81642b868402eab"
        );
    }

    #[test]
    fn shake_is_rejected_for_hmac() {
        assert_eq!(
            hmac_with_algorithm(b"k", b"m", HashAlgorithm::Shake128),
            Err(HmacError::UnsupportedAlgorithm(HashAlgorithm::Shake128))
        );
        assert_eq!(
            hmac_with_algorithm(b"k", b"m", HashAlgorithm::Shake256),
            Err(HmacError::UnsupportedAlgorithm(HashAlgorithm::Shake256))
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_case1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..13).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = hkdf_extract(Some(&salt), &ikm, HashAlgorithm::Sha2_256).unwrap();
        assert_eq!(hex(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let okm = hkdf(Some(&salt), &ikm, &info, 42, HashAlgorithm::Sha2_256).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        // Expand from the same PRK yields the same OKM.
        assert_eq!(hkdf_expand(&prk, &info, 42, HashAlgorithm::Sha2_256).unwrap(), okm);
    }

    #[test]
    fn hkdf_sha512_no_salt_no_info() {
        let okm = hkdf(None, &[0x0bu8; 22], b"", 42, HashAlgorithm::Sha2_512).unwrap();
        assert_eq!(
            hex(&okm),
            "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac"
        );
        let prk = hkdf_extract(None, &[0x0bu8; 22], HashAlgorithm::Sha2_512).unwrap();
        assert_eq!(
            hex(&prk),
            "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6"
        );
    }

    #[test]
    fn hkdf_rejects_oversized_output_and_bad_prk() {
        let prk = hkdf_extract(None, b"ikm", HashAlgorithm::Sha2_256).unwrap();
        assert_eq!(
            hkdf_expand(&prk, b"", 255 * 32 + 1, HashAlgorithm::Sha2_256),
            Err(HmacError::OutputTooLong { requested: 255 * 32 + 1, max: 255 * 32 })
        );
        assert_eq!(
            hkdf_expand(&prk[..31], b"", 32, HashAlgorithm::Sha2_256),
            Err(HmacError::InvalidPrkLength { expected: 32, actual: 31 })
        );
        // Zero-length output is allowed and empty.
        assert!(hkdf(None, b"ikm", b"info", 0, HashAlgorithm::Sha2_256).unwrap().is_empty());
    }
}
