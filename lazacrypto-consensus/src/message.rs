// Copyright (c) LazaCrypto contributors
// SPDX-License-Identifier: Apache-2.0

//! Canonical consensus message encoding with domain separation.
//!
//! Every signed consensus payload is the canonical encoding of a
//! [`ConsensusMessage`]:
//!
//! ```text
//! "LAZA-CONSENSUS-V1" || 0x00 || len(chain_id):u32be || chain_id ||
//!   kind:u8 || height:u64be || round:u64be || payload_hash:[u8;32]
//! ```
//!
//! Length-prefixing the chain id and fixing the widths of the other
//! fields makes the encoding unambiguous: no two distinct messages
//! (different chain, kind, height, round, or payload) can collide
//! into the same byte string, and a signature made for one chain /
//! height / round can never verify for another.

/// Domain-separation prefix for all consensus signing.
pub const CONSENSUS_DOMAIN: &str = "LAZA-CONSENSUS-V1";

/// Kind of consensus vote/proposal being signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VoteKind {
    /// A block proposal for `height`/`round`.
    Proposal,
    /// A prevote for the proposal identified by `payload_hash`.
    Prevote,
    /// A precommit for the proposal identified by `payload_hash`.
    Precommit,
}

impl VoteKind {
    fn discriminant(self) -> u8 {
        match self {
            VoteKind::Proposal => 1,
            VoteKind::Prevote => 2,
            VoteKind::Precommit => 3,
        }
    }
}

/// A consensus message to be signed by a validator key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsensusMessage {
    /// Chain identifier the vote belongs to (e.g. `"laza-1"`).
    pub chain_id: String,
    /// Vote kind (proposal / prevote / precommit).
    pub kind: VoteKind,
    /// Block height.
    pub height: u64,
    /// Consensus round at this height.
    pub round: u64,
    /// SHA-256 hash of the voted payload (block hash, empty hash for
    /// a nil vote, ...). Fixed 32 bytes.
    pub payload_hash: [u8; 32],
}

impl ConsensusMessage {
    /// Canonical encoding that is actually signed (see module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CONSENSUS_DOMAIN.len() + 1 + 4 + self.chain_id.len() + 1 + 8 + 8 + 32,
        );
        out.extend_from_slice(CONSENSUS_DOMAIN.as_bytes());
        out.push(0);
        out.extend_from_slice(&(self.chain_id.len() as u32).to_be_bytes());
        out.extend_from_slice(self.chain_id.as_bytes());
        out.push(self.kind.discriminant());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.round.to_be_bytes());
        out.extend_from_slice(&self.payload_hash);
        out
    }
}

/// Formal proofs (Kani/CBMC), compiled only under `cargo kani`.
/// Bounded arbitrary inputs prove the canonical encoding layout:
/// exact length arithmetic (no overflow), domain prefix, kind byte
/// position, and big-endian height/round placement.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(128)]
    fn encode_layout_length_and_fields() {
        // Kani's Arbitrary does not cover Vec<u8>; fixed-size array
        // plus a bounded length gives the same bounded search space.
        // ASCII-only modeling by construction (`% 128`, concrete loop
        // bounds; see keys/format.rs harness rationale): avoids CBMC
        // unwinding std UTF-8 validation / iterator machinery instead
        // of the encoding arithmetic under test.
        //
        // The bounds are deliberately tiny (concrete chain_id and
        // payload): symbolic String/Vec heap objects dominated the
        // CBMC formula (~110k steps even at chain_len <= 4, process
        // killed right after SSA conversion) while the layout
        // arithmetic itself is tiny. A concrete chain_id makes every
        // allocation size and offset in encode() concrete, leaving
        // only height/round/kind symbolic — every layout code path
        // still executes; variable-length layout is covered by the
        // unit/security tests instead.
        let chain_id = "test".to_string();
        let chain_len = chain_id.len();
        let kind = match kani::any::<u8>() % 3 {
            0 => VoteKind::Proposal,
            1 => VoteKind::Prevote,
            _ => VoteKind::Precommit,
        };
        let msg = ConsensusMessage {
            chain_id,
            kind,
            height: kani::any(),
            round: kani::any(),
            payload_hash: [7u8; 32],
        };
        let enc = msg.encode();
        assert_eq!(enc.len(), CONSENSUS_DOMAIN.len() + 1 + 4 + chain_len + 1 + 8 + 8 + 32);
        // Byte-wise domain check (slice starts_with/== lowers to a
        // memcmp loop CBMC unwinds without a usable bound).
        let domain = CONSENSUS_DOMAIN.as_bytes();
        for i in 0..domain.len() {
            assert_eq!(enc[i], domain[i]);
        }
        assert_eq!(enc[CONSENSUS_DOMAIN.len()], 0);
        let kind_idx = CONSENSUS_DOMAIN.len() + 1 + 4 + chain_len;
        assert!(matches!(enc[kind_idx], 1 | 2 | 3));
        let h_off = kind_idx + 1;
        // Byte-wise placement checks (indexed loops, concrete bounds)
        // instead of slice->array conversions via try_into/unwrap,
        // whose slice-index machinery bloats the CBMC formula.
        let hb = msg.height.to_be_bytes();
        for i in 0..8 {
            assert_eq!(enc[h_off + i], hb[i]);
        }
        let rb = msg.round.to_be_bytes();
        for i in 0..8 {
            assert_eq!(enc[h_off + 8 + i], rb[i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ConsensusMessage {
        ConsensusMessage {
            chain_id: "laza-1".to_string(),
            kind: VoteKind::Precommit,
            height: 42,
            round: 1,
            payload_hash: [7u8; 32],
        }
    }

    #[test]
    fn encoding_is_deterministic_and_unambiguous() {
        let a = sample();
        assert_eq!(a.encode(), a.encode());

        let mut b = sample();
        b.chain_id = "laza-2".to_string();
        assert_ne!(a.encode(), b.encode());

        let mut b = sample();
        b.kind = VoteKind::Prevote;
        assert_ne!(a.encode(), b.encode());

        let mut b = sample();
        b.height = 43;
        assert_ne!(a.encode(), b.encode());

        let mut b = sample();
        b.round = 2;
        assert_ne!(a.encode(), b.encode());

        let mut b = sample();
        b.payload_hash = [8u8; 32];
        assert_ne!(a.encode(), b.encode());

        // Length-prefixing kills concatenation ambiguity between
        // chain_id and the following fields.
        let mut c = sample();
        c.chain_id = "laza-1x".to_string();
        assert_ne!(a.encode(), c.encode());
    }
}
