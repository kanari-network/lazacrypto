// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! BIP39 seed derivation, re-exported from the leaf crate `lazacrypto-derive`.
//!
//! The implementation now lives in `lazacrypto-derive/` (crate
//! `lazacrypto-derive`, depends only on `shake`/`zeroize`) so the
//! derivation logic can be reused and audited independently of
//! `laza-crypto`. The functions are re-exported here with their original
//! `pub(super)` visibility so existing call sites (`keys.rs`,
//! `keys::hybrid`) are unchanged, and output remains identical to
//! the `lazacrypto-derive` implementation (domain `Laza-Mnemonic`;
//! see that crate for the breaking-change note).

pub(super) use lazacrypto_derive::{derive_classical_seed, derive_mnemonic_seed};
