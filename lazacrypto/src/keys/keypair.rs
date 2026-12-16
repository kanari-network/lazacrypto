// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! The `KeyPair` wallet key container: private/public key material,
//! address derivation helpers, tagged-address parsing/formatting, and
//! the redacted `Debug` impl. Split out of `keys.rs`.

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

use super::curve_type::CurveType;

/// Result of key generation containing private key, public key, and address
///
/// Security: Private key is automatically zeroized when dropped.
/// Clone is intentionally not implemented to prevent key material duplication.
/// Private key is NOT serialized by default for security.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct KeyPair {
    #[serde(skip)]
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    /// Optional post-quantum public key (hex) when applicable
    pub pqc_public_key: Option<String>,
    pub address: String,
    pub curve_type: CurveType,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("private_key", &"**REDACTED**")
            .field("public_key", &self.public_key)
            .field("address", &self.address)
            .field("curve_type", &self.curve_type)
            .finish()
    }
}

impl KeyPair {
    /// Export private key in a wrapper that zeroizes on drop
    /// Prefer this API to avoid accidental long-lived clones of secret material.
    pub fn export_private_key_secure(&self) -> Zeroizing<String> {
        Zeroizing::new(self.private_key.to_string())
    }

    /// Get public key as reference (avoid unnecessary cloning)
    pub fn get_public_key(&self) -> &str {
        &self.public_key
    }

    /// Get PQC public key if present
    pub fn get_pqc_public_key(&self) -> Option<String> {
        self.pqc_public_key.clone()
    }

    /// Get a reference to the PQC public key if present (avoids cloning)
    pub fn get_pqc_public_key_ref(&self) -> Option<&str> {
        self.pqc_public_key.as_deref()
    }

    /// Get address as reference (avoid unnecessary cloning)
    pub fn get_address(&self) -> &str {
        &self.address
    }

    /// Get a tagged address that includes curve type information
    /// Format: "curve_type:address" (e.g., "K256:0xabc123...")
    /// For hybrid keys, format is "curve_type:classical_pub:pqc_pub"
    /// This is the recommended way to store addresses for reliable curve detection
    pub fn tagged_address(&self) -> String {
        // For hybrid keys, include both classical and PQC public keys in the tag
        format!("{}:{}", self.curve_type, self.public_key)
    }

    /// Create a serializable version that includes private key (use with caution)
    /// This should only be used when explicitly needed for encrypted storage
    pub fn to_serializable_with_private_key(&self) -> serde_json::Value {
        serde_json::json!({
            "private_key": self.private_key.to_string(),
            "public_key": self.public_key,
            "address": self.address,
            "curve_type": self.curve_type,
        })
    }

    /// Parse a tagged address back into curve type and address
    /// Returns None if the address is not in tagged format
    pub fn parse_tagged_address(tagged: &str) -> Option<(CurveType, String)> {
        // Find the first colon to separate curve type from address
        // For hybrid keys, address contains ':' (format: "classical:pqc")
        // so we must use find() not split_once() to preserve the full address
        let colon_pos = tagged.find(':')?;
        let curve_str = &tagged[..colon_pos];
        let address_str = &tagged[colon_pos + 1..]; // Take everything after first colon

        let curve_type = CurveType::from_str(curve_str).ok()?;

        Some((curve_type, address_str.to_string()))
    }
}
