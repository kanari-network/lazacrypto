// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid KEM: P-384 ECDH + ML-KEM-1024.
//!
//! The classical side contributes P-384 ECDH (ephemeral-static) and the PQ
//! side contributes ML-KEM-1024. The shared secrets are combined with
//! HKDF-SHA3-256 over a domain-separated transcript.

use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

use crate::hashs::HashAlgorithm;
use crate::hashs::hmac::{hkdf_expand, hkdf_extract};
use crate::signatures::providers::ml_kem::{
    ML_KEM_1024_CIPHERTEXT_BYTES, ML_KEM_1024_PUBLIC_KEY_BYTES, decapsulate_mlkem1024,
    encapsulate_mlkem1024, generate_mlkem1024_keypair_bytes, mlkem1024_keypair_from_seed,
};

use super::super::{CurveType, KeyError, KeyPair, LAZAHYBRID_PREFIX};

const P384_PUBLIC_KEY_BYTES: usize = 97;
const P384_SECRET_KEY_BYTES: usize = 48;
const HYBRID_KEM_DOMAIN: &[u8] = b"LazaHybridKEM:P384r1MLKEM1024:v1";
const HYBRID_KEM_INFO: &[u8] = b"P384r1MLKEM1024 shared secret";

fn p384_public_bytes(pubkey: &P384PublicKey) -> Vec<u8> {
    pubkey.to_sec1_point(false).as_bytes().to_vec()
}

fn p384_secret_bytes(secret: &P384SecretKey) -> Zeroizing<[u8; P384_SECRET_KEY_BYTES]> {
    let bytes = secret.to_bytes();
    let mut out = Zeroizing::new([0u8; P384_SECRET_KEY_BYTES]);
    out.copy_from_slice(bytes.as_slice());
    out
}

fn build_hybrid_kem_keypair(
    p384_public: &[u8],
    p384_secret: &[u8; P384_SECRET_KEY_BYTES],
    mlkem_public: &[u8],
    mlkem_seed: &[u8],
) -> Result<KeyPair, KeyError> {
    let classical_public = hex::encode(p384_public);
    let mut classical_private = Zeroizing::new(hex::encode(p384_secret));
    let pqc_public = hex::encode(mlkem_public);
    let mut pqc_private = Zeroizing::new(hex::encode(mlkem_seed));

    let combined_public = format!("{classical_public}:{pqc_public}");
    let combined_private = Zeroizing::new(format!(
        "{LAZAHYBRID_PREFIX}{}:{}",
        classical_private.as_str(),
        pqc_private.as_str()
    ));
    classical_private.zeroize();
    pqc_private.zeroize();

    let mut hasher = Sha3_256::new();
    hasher.update(combined_public.as_bytes());
    let address = format!("0x{}", hex::encode(hasher.finalize()));

    Ok(KeyPair {
        private_key: combined_private,
        public_key: combined_public,
        pqc_public_key: Some(pqc_public),
        address,
        curve_type: CurveType::P384MlKem1024,
    })
}

pub fn generate_p384_mlkem1024_keypair() -> Result<KeyPair, KeyError> {
    let mut seed = Zeroizing::new([0u8; P384_SECRET_KEY_BYTES]);
    getrandom::fill(seed.as_mut()).map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    let (p384_pub_bytes, p384_sec_bytes) = {
        let p384_secret = P384SecretKey::from_slice(seed.as_ref())
            .map_err(|_| KeyError::GenerationFailed("Invalid P-384 key".to_string()))?;
        let p384_public = P384PublicKey::from(&p384_secret);
        let out = (p384_public_bytes(&p384_public), p384_secret_bytes(&p384_secret));
        drop(p384_secret); // upstream type does not impl Zeroize; drop ASAP
        out
    };
    seed.zeroize();

    let (mlkem_public, mlkem_seed) = generate_mlkem1024_keypair_bytes()
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    let out =
        build_hybrid_kem_keypair(&p384_pub_bytes, &p384_sec_bytes, &mlkem_public, &mlkem_seed);
    drop(p384_sec_bytes);
    out
}

pub fn keypair_from_p384_mlkem1024_seed(seed: &[u8]) -> Result<KeyPair, KeyError> {
    // Derive 48-byte P-384 scalar seed and 64-byte ML-KEM seed deterministically.
    let p384_material = crate::keys::mnemonic::derive_mnemonic_seed(seed, "P384MlKem1024-P384", 48);
    let mlkem_material =
        crate::keys::mnemonic::derive_mnemonic_seed(seed, "P384MlKem1024-MLKEM1024", 64);

    let p384_secret = P384SecretKey::from_slice(p384_material.as_ref())
        .map_err(|_| KeyError::GenerationFailed("invalid derived P-384 scalar".to_string()))?;
    let p384_public = P384PublicKey::from(&p384_secret);
    let (mlkem_public, mlkem_seed) = mlkem1024_keypair_from_seed(mlkem_material.as_ref())
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;

    let p384_pub_bytes = p384_public_bytes(&p384_public);
    let p384_sec_bytes = p384_secret_bytes(&p384_secret);
    let out =
        build_hybrid_kem_keypair(&p384_pub_bytes, &p384_sec_bytes, &mlkem_public, &mlkem_seed);
    drop(p384_sec_bytes);
    out
}

fn decode_hex_vec(s: &str, err: KeyError) -> Result<Vec<u8>, KeyError> {
    hex::decode(s).map_err(|_| err)
}

fn decode_hex_secret(s: &str, err: KeyError) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    // Wrap immediately so the decoded secret allocation is owned by Zeroizing.
    Ok(Zeroizing::new(decode_hex_vec(s, err)?))
}

fn parse_combined_public(public_key: &str) -> Result<(Vec<u8>, Vec<u8>), KeyError> {
    let (p384_hex, mlkem_hex) = public_key.split_once(':').ok_or(KeyError::InvalidPublicKey)?;
    let p384 = decode_hex_vec(p384_hex, KeyError::InvalidPublicKey)?;
    let mlkem = decode_hex_vec(mlkem_hex, KeyError::InvalidPublicKey)?;
    if p384.len() != P384_PUBLIC_KEY_BYTES || mlkem.len() != ML_KEM_1024_PUBLIC_KEY_BYTES {
        return Err(KeyError::InvalidPublicKey);
    }
    Ok((p384, mlkem))
}

type PrivateParts = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn parse_combined_private(private_key: &str) -> Result<PrivateParts, KeyError> {
    let raw = private_key.strip_prefix(LAZAHYBRID_PREFIX).ok_or(KeyError::InvalidPrivateKey)?;
    let (p384_hex, mlkem_hex) = raw.split_once(':').ok_or(KeyError::InvalidPrivateKey)?;
    let p384 = decode_hex_secret(p384_hex, KeyError::InvalidPrivateKey)?;
    let mlkem = decode_hex_secret(mlkem_hex, KeyError::InvalidPrivateKey)?;
    if p384.len() != P384_SECRET_KEY_BYTES || mlkem.len() != 64 {
        return Err(KeyError::InvalidPrivateKey);
    }
    Ok((p384, mlkem))
}

pub fn keypair_from_p384_mlkem1024_private_key(private_key: &str) -> Result<KeyPair, KeyError> {
    let (p384_secret_raw, mlkem_seed) = parse_combined_private(private_key)?;
    let p384_secret =
        P384SecretKey::from_slice(&p384_secret_raw).map_err(|_| KeyError::InvalidPrivateKey)?;
    let p384_public = P384PublicKey::from(&p384_secret);

    let (mlkem_public, mlkem_seed_norm) =
        mlkem1024_keypair_from_seed(&mlkem_seed).map_err(|_| KeyError::InvalidPrivateKey)?;

    let p384_pub_bytes = p384_public_bytes(&p384_public);
    let p384_sec_bytes = p384_secret_bytes(&p384_secret);
    // Use normalized seed from provider to keep canonical form.
    let out =
        build_hybrid_kem_keypair(&p384_pub_bytes, &p384_sec_bytes, &mlkem_public, &mlkem_seed_norm);
    drop(p384_sec_bytes);
    out
}

fn combine_shared_secret(
    ecdh_ss: &[u8],
    mlkem_ss: &[u8],
    transcript: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ecdh_ss.len() + mlkem_ss.len()));
    ikm.extend_from_slice(ecdh_ss);
    ikm.extend_from_slice(mlkem_ss);

    let mut prk = hkdf_extract(Some(HYBRID_KEM_DOMAIN), &ikm, HashAlgorithm::Sha3_256)
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    let mut okm = hkdf_expand(&prk, transcript, 32, HashAlgorithm::Sha3_256)
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm);
    prk.zeroize();
    okm.zeroize();
    Ok(out)
}

/// Encapsulate to a P384r1MLKEM1024 public key.
///
/// Returns (ciphertext, shared_secret) where ciphertext is
/// `p384_ephemeral_public(97) || mlkem_ciphertext(1568)`.
pub fn encapsulate_p384_mlkem1024(
    recipient_public_key: &str,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), KeyError> {
    let (p384_pub_bytes, mlkem_pub_bytes) = parse_combined_public(recipient_public_key)?;
    let recipient_p384 =
        P384PublicKey::from_sec1_bytes(&p384_pub_bytes).map_err(|_| KeyError::InvalidPublicKey)?;

    let mut eph_seed = [0u8; P384_SECRET_KEY_BYTES];
    getrandom::fill(&mut eph_seed).map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
    let ephemeral = P384SecretKey::from_slice(&eph_seed)
        .map_err(|_| KeyError::GenerationFailed("Invalid ephemeral P-384 key".to_string()))?;
    eph_seed.zeroize();
    let ephemeral_public = P384PublicKey::from(&ephemeral);
    let ecdh =
        p384::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient_p384.as_affine());
    drop(ephemeral);
    let ecdh_ss = Zeroizing::new(ecdh.raw_secret_bytes().as_slice().to_vec());
    let eph_pub_bytes = p384_public_bytes(&ephemeral_public);

    let (mlkem_ct, mlkem_ss) = encapsulate_mlkem1024(&mlkem_pub_bytes)
        .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;

    let mut transcript = Vec::with_capacity(
        HYBRID_KEM_INFO.len()
            + p384_pub_bytes.len()
            + mlkem_pub_bytes.len()
            + eph_pub_bytes.len()
            + mlkem_ct.len(),
    );
    transcript.extend_from_slice(HYBRID_KEM_INFO);
    transcript.extend_from_slice(&p384_pub_bytes);
    transcript.extend_from_slice(&mlkem_pub_bytes);
    transcript.extend_from_slice(&eph_pub_bytes);
    transcript.extend_from_slice(&mlkem_ct);

    let shared = combine_shared_secret(ecdh_ss.as_slice(), mlkem_ss.as_slice(), &transcript)?;

    let mut ciphertext = Vec::with_capacity(eph_pub_bytes.len() + mlkem_ct.len());
    ciphertext.extend_from_slice(&eph_pub_bytes);
    ciphertext.extend_from_slice(&mlkem_ct);
    Ok((ciphertext, shared))
}

/// Decapsulate a P384r1MLKEM1024 ciphertext with the recipient private key.
pub fn decapsulate_p384_mlkem1024(
    recipient_private_key: &str,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    if ciphertext.len() != P384_PUBLIC_KEY_BYTES + ML_KEM_1024_CIPHERTEXT_BYTES {
        return Err(KeyError::InvalidPublicKey);
    }
    let (eph_pub_bytes, mlkem_ct) = ciphertext.split_at(P384_PUBLIC_KEY_BYTES);

    let (p384_secret_raw, mlkem_seed) = parse_combined_private(recipient_private_key)?;
    let p384_secret =
        P384SecretKey::from_slice(&p384_secret_raw).map_err(|_| KeyError::InvalidPrivateKey)?;
    let p384_public = P384PublicKey::from(&p384_secret);
    let (mlkem_public, _mlkem_seed_norm) =
        mlkem1024_keypair_from_seed(&mlkem_seed).map_err(|_| KeyError::InvalidPrivateKey)?;

    let sender_eph =
        P384PublicKey::from_sec1_bytes(eph_pub_bytes).map_err(|_| KeyError::InvalidPublicKey)?;
    let ecdh = p384::ecdh::diffie_hellman(p384_secret.to_nonzero_scalar(), sender_eph.as_affine());
    drop(p384_secret);
    let ecdh_ss = Zeroizing::new(ecdh.raw_secret_bytes().as_slice().to_vec());

    let mlkem_ss =
        decapsulate_mlkem1024(&mlkem_seed, mlkem_ct).map_err(|_| KeyError::InvalidPublicKey)?;

    let recipient_p384_bytes = p384_public_bytes(&p384_public);
    let mut transcript = Vec::with_capacity(
        HYBRID_KEM_INFO.len()
            + recipient_p384_bytes.len()
            + mlkem_public.len()
            + eph_pub_bytes.len()
            + mlkem_ct.len(),
    );
    transcript.extend_from_slice(HYBRID_KEM_INFO);
    transcript.extend_from_slice(&recipient_p384_bytes);
    transcript.extend_from_slice(&mlkem_public);
    transcript.extend_from_slice(eph_pub_bytes);
    transcript.extend_from_slice(mlkem_ct);

    combine_shared_secret(ecdh_ss.as_slice(), mlkem_ss.as_slice(), &transcript)
}
