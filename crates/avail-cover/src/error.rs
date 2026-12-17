// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use core::fmt;

/// Why one leaf was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafError {
    /// The item is shorter or longer than its own length fields say.
    ItemLength,
    /// A Merkle proof has more than [`crate::MAX_PROOF_LEN`] siblings.
    ProofTooLong,
    /// `ctHash` is zero: the padding value of a blob tree, never a ciphertext.
    ZeroCtHash,
    /// `parentIndexPlusOne` does not fit the 40 bits `CRISPProgram` publishes.
    ParentTooWide,
    /// The blob root is zero.
    ZeroBlobRoot,
    /// The path of `keccak256(ctHash)` does not end at the blob root.
    BlobPath,
    /// The blob-tree leaf index has bits left after the proof is consumed.
    BlobIndexNotConsumed,
    /// The data-root index has bits left after its proof is consumed.
    DataRootIndexNotConsumed,
    /// The field element a leaf digest reduced to is not below the modulus.
    FieldNotCanonical,
}

/// Why no cover exists for an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The header item is not exactly [`crate::HEADER_LEN`] bytes.
    HeaderLength,
    /// `n` is zero: a round without inputs has no tree and needs no cover.
    NoLeaves,
    /// The header's root is not below the field modulus, so no tree can have it.
    RootNotCanonical,
    /// Leaf `index` was refused.
    Leaf { index: u64, error: LeafError },
    /// The input ended before leaf `index`, so the host disagrees with the header on `n`.
    MissingLeaf { index: u64 },
    /// The tree over the leaves has another root than the header's.
    RootMismatch,
    /// More items than the header's `n` has leaves. The guest never reads past the last leaf, so
    /// only hosts see this (the worker refuses such an input file as well).
    TrailingItems,
}

impl LeafError {
    /// A stable number for each reason, for harnesses that compare outcomes across backends.
    pub const fn code(&self) -> u32 {
        match self {
            Self::ItemLength => 1,
            Self::ProofTooLong => 2,
            Self::ZeroCtHash => 3,
            Self::ParentTooWide => 4,
            Self::ZeroBlobRoot => 5,
            Self::BlobPath => 6,
            Self::BlobIndexNotConsumed => 7,
            Self::DataRootIndexNotConsumed => 8,
            Self::FieldNotCanonical => 9,
        }
    }
}

impl Error {
    /// A stable number for each reason: 1 to 7 for the round, `16 + LeafError::code` for a leaf.
    pub const fn code(&self) -> u32 {
        match self {
            Self::HeaderLength => 1,
            Self::NoLeaves => 2,
            Self::RootNotCanonical => 3,
            Self::MissingLeaf { .. } => 4,
            Self::RootMismatch => 5,
            Self::TrailingItems => 6,
            Self::Leaf { error, .. } => 16 + error.code(),
        }
    }

    /// The leaf the error is about, or zero for errors about the round.
    pub const fn index(&self) -> u64 {
        match self {
            Self::Leaf { index, .. } | Self::MissingLeaf { index } => *index,
            _ => 0,
        }
    }
}

impl fmt::Display for LeafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ItemLength => "leaf item length does not match its fields",
            Self::ProofTooLong => "a Merkle proof is longer than 32 siblings",
            Self::ZeroCtHash => "ctHash is zero",
            Self::ParentTooWide => "parentIndexPlusOne is wider than 40 bits",
            Self::ZeroBlobRoot => "blob root is zero",
            Self::BlobPath => "the ctHash path does not end at the blob root",
            Self::BlobIndexNotConsumed => "blob leaf index has bits left after its proof",
            Self::DataRootIndexNotConsumed => "data root index has bits left after its proof",
            Self::FieldNotCanonical => "reduced leaf is not below the field modulus",
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderLength => f.write_str("the header item has the wrong length"),
            Self::NoLeaves => f.write_str("a round without inputs has no cover"),
            Self::RootNotCanonical => f.write_str("the header root is not below the field modulus"),
            Self::Leaf { index, error } => write!(f, "leaf {index}: {error}"),
            Self::MissingLeaf { index } => write!(f, "the input ended before leaf {index}"),
            Self::RootMismatch => f.write_str("the leaves do not have the header's root"),
            Self::TrailingItems => f.write_str("more items than the header's n has leaves"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LeafError {}
#[cfg(feature = "std")]
impl std::error::Error for Error {}
