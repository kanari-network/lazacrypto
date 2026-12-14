// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Trait-based signing/verification API, modelled on the trait style
//! popularized by `fastcrypto` (Mysten Labs) so that signers can be
//! plugged in from outside this crate (HSMs, KMS, remote signers)
//! behind a uniform interface.
//!
//! Mapping to fastcrypto's traits:
//! - `SigningKey` ≈ fastcrypto `SigningKey`
//!   (here `sign` is fallible: laza's dispatch validates keys/messages)
//! - `VerifyingKey` ≈ fastcrypto `VerifyingKey` (incl. a default
//!   `verify_batch`; empty batches are rejected, matching laza's
//!   fail-closed batch contract)
//! - `Authenticator` ≈ fastcrypto `Authenticator`
//!   (one handle that both signs and verifies)
//! - `CryptoKeyPair` ≈ fastcrypto `KeyPair`
//!   (seeded generation via `from_seed`, random `generate`)
//!
//! Deliberately **not** covered: fastcrypto's `AggregateAuthenticator`
//! (BLS signature aggregation) — laza has no BLS; use batch
//! verification (`verify_batch` / `verify_batch_with_curve`) instead.
//!
//! # Example
//!
//! ```
//! use laza_crypto::CurveType;
//! use laza_crypto::signatures::{LazaKeyPair, SigningKey, VerifyingKey};
//!
//! let kp = LazaKeyPair::generate_random(CurveType::Ed25519).unwrap();
//! let sig = kp.signing_key().sign(b"hello").unwrap();
//! assert!(kp.signing_key().public_key().verify(b"hello", &sig).unwrap());
//! assert!(!kp.verifying_key().verify(b"tampered", &sig).unwrap());
//! ```
//!
//! # Plugging in an external signer (HSM/KMS sketch)
//!
//! ```text
//! struct HsmKey { /* PKCS#11 session handle or KMS client */ }
//! impl SigningKey for HsmKey {
//!     type PublicKey = HsmPublicKey;   // your verifying-key type
//!     type Signature = LazaSignature;  // or your own signature bytes type
//!     fn curve_type(&self) -> CurveType { CurveType::Ed25519 }
//!     fn public_key(&self) -> HsmPublicKey { /* ... */ }
//!     fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError> {
//!         // call the HSM here; the secret never enters this process
//!         # todo!()
//!     }
//! }
//! ```

use zeroize::Zeroizing;

use crate::keys::{
    CurveType, KeyError, KeyPair as WalletKeyPair, generate_keypair, keypair_from_private_key,
    keypair_from_seed,
};
use crate::signatures::{SignatureError, sign_message, verify_signature_with_keypair};

/// A signing (secret) key that signs messages for `curve_type`.
pub trait SigningKey {
    /// Verifying-key type for this signing key.
    type PublicKey: VerifyingKey<SigningKey = Self, Signature = Self::Signature>;

    /// Signature type produced by this key.
    type Signature: AsRef<[u8]>;

    /// The curve/algorithm this key is for.
    fn curve_type(&self) -> CurveType;

    /// The matching verifying key.
    fn public_key(&self) -> Self::PublicKey;

    /// Sign `message`.
    fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError>;
}

/// A verifying (public) key that verifies signatures for `curve_type`.
pub trait VerifyingKey {
    /// Signing-key type matching this verifying key.
    type SigningKey: SigningKey<PublicKey = Self, Signature = Self::Signature>;

    /// Signature type accepted by this key.
    type Signature: AsRef<[u8]>;

    /// The curve/algorithm this key is for.
    fn curve_type(&self) -> CurveType;

    /// Verify `signature` over `message` (strict laza semantics:
    /// weak keys and malleable encodings are rejected).
    fn verify(&self, message: &[u8], signature: &Self::Signature) -> Result<bool, SignatureError>;

    /// Default batch verification: verifies each pair with [`verify`](Self::verify).
    /// Empty or length-mismatched batches are an error (fail-closed,
    /// matching laza's existing batch APIs).
    fn verify_batch(
        &self,
        messages: &[&[u8]],
        signatures: &[Self::Signature],
    ) -> Result<bool, SignatureError> {
        if messages.is_empty() || messages.len() != signatures.len() {
            return Err(SignatureError::InvalidFormat(
                "batch verification requires non-empty, equal-length inputs".to_string(),
            ));
        }
        for (message, signature) in messages.iter().zip(signatures.iter()) {
            if !self.verify(message, signature)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// A single handle that both signs and verifies — the shape used by
/// HSM/KMS-backed keys where one token handle does both operations.
pub trait Authenticator {
    /// Signature type produced/accepted by this handle.
    type Signature: AsRef<[u8]>;

    /// The curve/algorithm this handle is for.
    fn curve_type(&self) -> CurveType;

    /// Sign `message`.
    fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError>;

    /// Verify `signature` over `message`.
    fn verify(&self, message: &[u8], signature: &Self::Signature) -> Result<bool, SignatureError>;
}

/// A keypair: a signing key plus its verifying key, constructible
/// from deterministic seed material (mirrors fastcrypto's `KeyPair`).
pub trait CryptoKeyPair {
    /// Signing-key half.
    type SigningKey: SigningKey<PublicKey = Self::VerifyingKey, Signature = Self::Signature>;

    /// Verifying-key half.
    type VerifyingKey: VerifyingKey<SigningKey = Self::SigningKey, Signature = Self::Signature>;

    /// Signature type of this keypair.
    type Signature: AsRef<[u8]>;

    /// The curve/algorithm this keypair is for.
    fn curve_type(&self) -> CurveType;

    /// The signing-key half.
    fn signing_key(&self) -> &Self::SigningKey;

    /// The verifying-key half.
    fn verifying_key(&self) -> &Self::VerifyingKey;

    /// Deterministic construction from seed material (domain-separated
    /// per curve inside laza; see `keypair_from_seed`).
    fn from_seed(seed: &[u8], curve: CurveType) -> Result<Self, KeyError>
    where
        Self: Sized;

    /// Fresh keypair from OS randomness (random 64-byte seed through
    /// [`from_seed`](Self::from_seed)). For direct per-curve random
    /// generation identical to `generate_keypair`, see
    /// `LazaKeyPair::generate_random`.
    fn generate(curve: CurveType) -> Result<Self, KeyError>
    where
        Self: Sized,
    {
        use rand::{TryRng, rngs::SysRng};
        let mut seed = [0u8; 64];
        SysRng
            .try_fill_bytes(&mut seed)
            .map_err(|e| KeyError::GenerationFailed(format!("OS randomness failed: {e}")))?;
        Self::from_seed(&seed, curve)
    }
}

// ---------- concrete software keys ----------

/// Raw signature bytes from laza's software keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazaSignature(Vec<u8>);

impl LazaSignature {
    /// Wrap raw signature bytes.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The raw signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume into raw signature bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for LazaSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for LazaSignature {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Verifying (public) half of a laza software key.
#[derive(Debug, Clone)]
pub struct LazaVerifyingKey {
    public_key: String,
    pqc_public_key: Option<String>,
    curve_type: CurveType,
}

impl LazaVerifyingKey {
    /// Build from a wallet keypair's public half.
    #[must_use]
    pub fn new(wallet: &WalletKeyPair) -> Self {
        Self {
            public_key: wallet.public_key.clone(),
            pqc_public_key: wallet.pqc_public_key.clone(),
            curve_type: wallet.curve_type,
        }
    }

    /// Build from explicit parts.
    #[must_use]
    pub fn from_parts(
        public_key: String,
        pqc_public_key: Option<String>,
        curve_type: CurveType,
    ) -> Self {
        Self { public_key, pqc_public_key, curve_type }
    }

    /// The stored public-key string (hex; `classical:pqc` for hybrids).
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
}

impl VerifyingKey for LazaVerifyingKey {
    type SigningKey = LazaSigningKey;
    type Signature = LazaSignature;

    fn curve_type(&self) -> CurveType {
        self.curve_type
    }

    fn verify(&self, message: &[u8], signature: &Self::Signature) -> Result<bool, SignatureError> {
        // Go through verify_signature_with_keypair (wallet parity):
        // it knows how to split hybrid combined public keys.
        let wallet = WalletKeyPair {
            private_key: Zeroizing::new(String::new()),
            public_key: self.public_key.clone(),
            pqc_public_key: self.pqc_public_key.clone(),
            address: String::new(),
            curve_type: self.curve_type,
        };
        verify_signature_with_keypair(&wallet, message, signature.as_ref())
    }
}

/// Signing (secret) half of a laza software key.
pub struct LazaSigningKey {
    private_key: Zeroizing<String>,
    curve_type: CurveType,
    verifying: LazaVerifyingKey,
}

impl LazaSigningKey {
    /// Build from a wallet keypair (secret is copied zeroizing).
    #[must_use]
    pub fn new(wallet: &WalletKeyPair) -> Self {
        Self {
            private_key: wallet.export_private_key_secure(),
            curve_type: wallet.curve_type,
            verifying: LazaVerifyingKey::new(wallet),
        }
    }

    /// The matching verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> &LazaVerifyingKey {
        &self.verifying
    }
}

impl std::fmt::Debug for LazaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never leak secret material through Debug (mirrors WalletKeyPair).
        f.debug_struct("LazaSigningKey")
            .field("private_key", &"**REDACTED**")
            .field("curve_type", &self.curve_type)
            .finish()
    }
}

impl SigningKey for LazaSigningKey {
    type PublicKey = LazaVerifyingKey;
    type Signature = LazaSignature;

    fn curve_type(&self) -> CurveType {
        self.curve_type
    }

    fn public_key(&self) -> Self::PublicKey {
        self.verifying.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError> {
        sign_message(&self.private_key, message, self.curve_type).map(LazaSignature::from_bytes)
    }
}

// ---------- concrete keypair ----------

/// A laza software keypair behind the trait API: wraps the wallet
/// [`KeyPair`](crate::keys::KeyPair) and splits it into
/// [`LazaSigningKey`] / [`LazaVerifyingKey`] halves.
#[derive(Debug)]
pub struct LazaKeyPair {
    wallet: WalletKeyPair,
    signing: LazaSigningKey,
    verifying: LazaVerifyingKey,
}

impl LazaKeyPair {
    /// Wrap an existing wallet keypair.
    #[must_use]
    pub fn new(wallet: WalletKeyPair) -> Self {
        let signing = LazaSigningKey::new(&wallet);
        let verifying = LazaVerifyingKey::new(&wallet);
        Self { wallet, signing, verifying }
    }

    /// The wrapped wallet keypair.
    #[must_use]
    pub fn wallet_keypair(&self) -> &WalletKeyPair {
        &self.wallet
    }

    /// Direct OS-random generation (identical to `generate_keypair`).
    pub fn generate_random(curve: CurveType) -> Result<Self, KeyError> {
        Ok(Self::new(generate_keypair(curve)?))
    }

    /// Derive from a BIP39 mnemonic phrase.
    pub fn from_mnemonic(phrase: &str, curve: CurveType) -> Result<Self, KeyError> {
        Ok(Self::new(crate::keys::keypair_from_mnemonic(phrase, curve)?))
    }

    /// Import from a (possibly prefixed) private key.
    pub fn from_private_key(private_key: &str, curve: CurveType) -> Result<Self, KeyError> {
        Ok(Self::new(keypair_from_private_key(private_key, curve)?))
    }

    /// The signing-key half.
    #[must_use]
    pub fn signing_key(&self) -> &LazaSigningKey {
        &self.signing
    }

    /// The verifying-key half.
    #[must_use]
    pub fn verifying_key(&self) -> &LazaVerifyingKey {
        &self.verifying
    }

    /// The curve/algorithm of this keypair.
    #[must_use]
    pub fn curve_type(&self) -> CurveType {
        self.wallet.curve_type
    }
}

impl CryptoKeyPair for LazaKeyPair {
    type SigningKey = LazaSigningKey;
    type VerifyingKey = LazaVerifyingKey;
    type Signature = LazaSignature;

    fn curve_type(&self) -> CurveType {
        self.wallet.curve_type
    }

    fn signing_key(&self) -> &Self::SigningKey {
        &self.signing
    }

    fn verifying_key(&self) -> &Self::VerifyingKey {
        &self.verifying
    }

    fn from_seed(seed: &[u8], curve: CurveType) -> Result<Self, KeyError> {
        Ok(Self::new(keypair_from_seed(seed, curve)?))
    }
}

impl Authenticator for LazaKeyPair {
    type Signature = LazaSignature;

    fn curve_type(&self) -> CurveType {
        self.wallet.curve_type
    }

    fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError> {
        self.signing.sign(message)
    }

    fn verify(&self, message: &[u8], signature: &Self::Signature) -> Result<bool, SignatureError> {
        self.verifying.verify(message, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_keys_roundtrip_across_curves() {
        for curve in [
            CurveType::Ed25519,
            CurveType::K256,
            CurveType::P256,
            CurveType::P384,
            CurveType::P521,
            CurveType::Dilithium3,
            CurveType::FnDsa512,
            CurveType::K256Dilithium3,
            CurveType::Ed25519Dilithium3,
        ] {
            let kp = LazaKeyPair::generate_random(curve).unwrap();
            assert_eq!(kp.curve_type(), curve);
            assert_eq!(kp.signing_key().curve_type(), curve);
            assert_eq!(kp.verifying_key().curve_type(), curve);

            let sig = kp.signing_key().sign(b"hello").unwrap();
            assert!(kp.signing_key().public_key().verify(b"hello", &sig).unwrap(), "{curve}");
            assert!(kp.verifying_key().verify(b"hello", &sig).unwrap(), "{curve}");
            assert!(!kp.verifying_key().verify(b"tampered", &sig).unwrap(), "{curve}");

            // Authenticator facade on the keypair itself.
            let sig2 = kp.sign(b"hello").unwrap();
            assert!(kp.verify(b"hello", &sig2).unwrap(), "{curve}");
        }
    }

    #[test]
    fn trait_generate_and_from_seed_are_deterministic() {
        let seed = [7u8; 64];
        let a = LazaKeyPair::from_seed(&seed, CurveType::K256).unwrap();
        let b = LazaKeyPair::from_seed(&seed, CurveType::K256).unwrap();
        assert_eq!(a.wallet_keypair().address, b.wallet_keypair().address);

        let generated = LazaKeyPair::generate(CurveType::Ed25519).unwrap();
        let sig = generated.sign(b"x").unwrap();
        assert!(generated.verify(b"x", &sig).unwrap());
    }

    #[test]
    fn verify_batch_default_impl() {
        let kp = LazaKeyPair::generate_random(CurveType::Ed25519).unwrap();
        let vk = kp.verifying_key();
        let sig_a = kp.signing_key().sign(b"a").unwrap();
        let sig_b = kp.signing_key().sign(b"b").unwrap();
        assert!(
            vk.verify_batch(&[b"a".as_slice(), b"b".as_slice()], &[sig_a.clone(), sig_b.clone()])
                .unwrap()
        );
        // One bad signature fails the whole batch (fail-closed).
        let bad = LazaSignature::from_bytes(vec![0u8; 64]);
        assert!(!vk.verify_batch(&[b"a".as_slice(), b"b".as_slice()], &[sig_a, bad]).unwrap());
        // Empty batch is an error, matching laza's batch contract.
        assert!(vk.verify_batch(&[], &[]).is_err());
    }

    #[test]
    fn signing_key_debug_redacts_secret() {
        let kp = LazaKeyPair::generate_random(CurveType::Ed25519).unwrap();
        let secret = kp.wallet_keypair().export_private_key_secure().to_string();
        for rendered in [format!("{:?}", kp.signing_key()), format!("{kp:?}")] {
            assert!(!rendered.contains(&secret), "Debug output leaked the private key");
            assert!(rendered.contains("REDACTED"));
        }
    }

    #[test]
    fn mlkem_signing_key_errors_like_dispatch() {
        let kp = LazaKeyPair::generate_random(CurveType::MlKem768).unwrap();
        assert!(kp.signing_key().sign(b"x").is_err());
        let bogus = LazaSignature::from_bytes(vec![0u8; 64]);
        assert!(kp.verifying_key().verify(b"x", &bogus).is_err());
    }

    /// A stand-in for an external (HSM/KMS) signer: holds no secret
    /// material itself, delegates to a software key behind the trait.
    /// Generic code written against `Authenticator`/`SigningKey`
    /// works with it unchanged — that is the pluggability point.
    struct ExternalSigner {
        inner: LazaSigningKey,
    }

    impl Authenticator for ExternalSigner {
        type Signature = LazaSignature;

        fn curve_type(&self) -> CurveType {
            self.inner.curve_type()
        }

        fn sign(&self, message: &[u8]) -> Result<Self::Signature, SignatureError> {
            self.inner.sign(message)
        }

        fn verify(
            &self,
            message: &[u8],
            signature: &Self::Signature,
        ) -> Result<bool, SignatureError> {
            self.inner.verifying_key().verify(message, signature)
        }
    }

    fn sign_and_verify_with<A: Authenticator>(auth: &A, message: &[u8]) -> bool {
        let sig = auth.sign(message).unwrap();
        auth.verify(message, &sig).unwrap()
    }

    #[test]
    fn external_signer_plugs_into_generic_code() {
        let kp = LazaKeyPair::generate_random(CurveType::K256Dilithium3).unwrap();
        let external = ExternalSigner { inner: LazaSigningKey::new(kp.wallet_keypair()) };
        assert!(sign_and_verify_with(&external, b"via trait"));
        assert_eq!(external.curve_type(), CurveType::K256Dilithium3);
    }
}
