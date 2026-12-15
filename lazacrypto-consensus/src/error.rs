// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

use thiserror::Error;

use laza_crypto::keys::{CurveType, KeyError};
use laza_crypto::signatures::SignatureError;

/// Errors from consensus signing/verification/registry operations.
#[derive(Debug, Error)]
pub enum ConsensusError {
    /// Underlying signature operation failed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
    /// Underlying key operation failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Curve cannot be used for consensus signing (KEM/session curves).
    #[error("curve {0} cannot sign consensus messages")]
    UnsupportedCurve(CurveType),
    /// Malformed vote/registry input.
    #[error("invalid consensus input: {0}")]
    InvalidInput(String),
    /// Voter is not present in the registry.
    #[error("unknown validator: {0}")]
    UnknownValidator(String),
    /// Voter is already registered.
    #[error("validator already registered: {0}")]
    AlreadyRegistered(String),
    /// Voter was already revoked.
    #[error("validator already revoked: {0}")]
    AlreadyRevoked(String),
    /// Voter exists but is revoked.
    #[error("validator is revoked: {0}")]
    RevokedValidator(String),
}
