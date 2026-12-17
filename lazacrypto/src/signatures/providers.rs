// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Crate-private provider plumbing behind the public PQC entry points
//! in the parent `signatures` module (`dilithium`, `fn_dsa`, `sphincs`,
//! and the ML-KEM helpers in `keys::pqc::kem`). Grouped here so the public
//! scheme files stay one-per-algorithm at the top level; the parent
//! module re-exports these under their historical
//! `signatures::*_provider` paths.

pub(crate) mod fn_dsa;
pub(crate) mod ml_dsa;
pub(crate) mod ml_kem;
#[cfg(feature = "slh-dsa")]
pub(crate) mod slh_dsa;
