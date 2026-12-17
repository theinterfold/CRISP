// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{verify_avail_proof, Backend, Error, Header, InputTree, Leaf, LeafError};
use alloc::vec::Vec;

/// What the guest proves about a round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cover {
    /// The input root, the header's bytes: never serialized from a computed field element.
    pub root: [u8; 32],
    /// The data-root commitments of the leaves, ascending and without duplicates.
    pub commitments: Vec<[u8; 32]>,
}

/// Checks the leaves of a round one at a time, holding one pending node per tree level and one
/// commitment per run of equal ones.
pub struct CoverBuilder<B: Backend> {
    backend: B,
    n: u64,
    root: B::Field,
    header_root: [u8; 32],
    tree: InputTree<B::Field>,
    commitments: Vec<[u8; 32]>,
}

impl<B: Backend> CoverBuilder<B> {
    /// Starts a cover for `header`. Refuses a round without leaves and a root that is not a field
    /// element.
    pub fn new(backend: B, header: &Header) -> Result<Self, Error> {
        if header.n == 0 {
            return Err(Error::NoLeaves);
        }
        let root = backend
            .field_from_be(&header.root)
            .ok_or(Error::RootNotCanonical)?;
        Ok(Self {
            backend,
            n: header.n,
            root,
            header_root: header.root,
            tree: InputTree::new(header.n),
            commitments: Vec::new(),
        })
    }

    /// The number of leaves checked so far.
    pub fn count(&self) -> u64 {
        self.tree.count()
    }

    /// Checks the next leaf: its ciphertext hash is non-zero and on Avail, and it enters the tree
    /// at the next position.
    ///
    /// # Panics
    /// When `n` leaves have been pushed already.
    pub fn push(&mut self, leaf: &Leaf) -> Result<(), LeafError> {
        assert!(
            self.tree.count() < self.n,
            "more leaves than the header's n"
        );
        if leaf.ct_hash == [0; 32] {
            return Err(LeafError::ZeroCtHash);
        }
        let digest = crate::leaf_digest::<B>(
            &leaf.ct_hash,
            &leaf.commitment,
            &leaf.slot,
            leaf.parent_plus_one,
        )?;
        let commitment = verify_avail_proof::<B>(&leaf.ct_hash, &leaf.proof)?;
        let element = self
            .backend
            .field_from_be(&digest)
            .ok_or(LeafError::FieldNotCanonical)?;

        // Leaves posted together share a commitment, so skipping a repeat of the last one keeps
        // the list near the number of distinct ones.
        if self.commitments.last() != Some(&commitment) {
            self.commitments.push(commitment);
        }
        self.tree.push(&mut self.backend, element);
        Ok(())
    }

    /// Ends the cover: `n` leaves must have been pushed and their root must equal the header's.
    pub fn finish(mut self) -> Result<Cover, Error> {
        if self.tree.count() != self.n {
            return Err(Error::MissingLeaf {
                index: self.tree.count(),
            });
        }
        let computed = self.tree.finish(&mut self.backend).ok_or(Error::NoLeaves)?;
        // The modular equality, which enforces both sides reduced.
        if !self.backend.eq(&computed, &self.root) {
            return Err(Error::RootMismatch);
        }
        self.commitments.sort_unstable();
        self.commitments.dedup();
        Ok(Cover {
            root: self.header_root,
            commitments: self.commitments,
        })
    }
}

/// The cover of the round `header` describes, over exactly `header.n` leaves taken from `leaves`.
/// The iterator is not polled again after the last leaf: a guest has no item to read there, and
/// an extra one means the host disagrees on `n`.
pub fn cover<B: Backend>(
    backend: B,
    header: &Header,
    mut leaves: impl Iterator<Item = Result<Leaf, LeafError>>,
) -> Result<Cover, Error> {
    let mut builder = CoverBuilder::new(backend, header)?;
    for index in 0..header.n {
        let leaf = leaves
            .next()
            .ok_or(Error::MissingLeaf { index })?
            .map_err(|error| Error::Leaf { index, error })?;
        builder
            .push(&leaf)
            .map_err(|error| Error::Leaf { index, error })?;
    }
    builder.finish()
}

/// The cover of a round given as the guest's input items: the header, then one item per leaf.
/// Hosts predict the guest's journal with this. Unlike the guest, which stops after `n` leaves, it
/// refuses extra items.
pub fn cover_items<B: Backend, T: AsRef<[u8]>>(
    backend: B,
    items: &[T],
) -> Result<(Header, Cover), Error> {
    let (header, leaves) = items.split_first().ok_or(Error::HeaderLength)?;
    let header = Header::decode(header.as_ref())?;
    if leaves.len() as u64 > header.n {
        return Err(Error::TrailingItems);
    }
    let cover = cover(
        backend,
        &header,
        leaves.iter().map(|item| Leaf::decode(item.as_ref())),
    )?;
    Ok((header, cover))
}
