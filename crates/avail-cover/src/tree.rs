// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::Backend;
use alloc::vec::Vec;

/// The depth of the input tree over `n` leaves: `max(ceil(log2 n), 1)`, as the host's
/// `MerkleTreeBuilder` and the Noir `LazyIMT` fix it. `n` must be at least 1.
pub fn depth_for(n: u64) -> usize {
    if n <= 2 {
        1
    } else {
        (u64::BITS - (n - 1).leading_zeros()) as usize
    }
}

/// The root of a lazy incremental Merkle tree of depth `depth`, built leaf by leaf with only one
/// pending node per level in memory: the leaves in order, zero-padded on the right, where the zero
/// node of level `k + 1` is `Poseidon(zero_k, zero_k)` and `zero_0 = 0`.
pub struct InputTree<F> {
    depth: usize,
    count: u64,
    /// `pending[k]` is a finished left node of level `k` whose right sibling is still to come.
    /// `pending[depth]` is the root of a full tree.
    pending: Vec<Option<F>>,
}

impl<F: Clone> InputTree<F> {
    /// An empty tree for exactly `n >= 1` leaves.
    pub fn new(n: u64) -> Self {
        assert!(n >= 1, "a tree has at least one leaf");
        let depth = depth_for(n);
        Self {
            depth,
            count: 0,
            pending: alloc::vec![None; depth + 1],
        }
    }

    /// The leaves pushed so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Appends the next leaf, a canonical field element. At most `n` leaves may be pushed.
    pub fn push<B: Backend<Field = F>>(&mut self, backend: &mut B, leaf: F) {
        self.count += 1;
        let mut node = leaf;
        for level in 0..self.depth {
            match self.pending[level].take() {
                Some(left) => node = backend.hash2(&left, &node),
                None => {
                    self.pending[level] = Some(node);
                    return;
                }
            }
        }
        self.pending[self.depth] = Some(node);
    }

    /// The root over the `count` leaves pushed so far, or `None` when there are none or more than
    /// the tree holds.
    pub fn finish<B: Backend<Field = F>>(mut self, backend: &mut B) -> Option<F> {
        if let Some(root) = self.pending[self.depth].take() {
            return Some(root);
        }
        // Fold the right edge: at each level the partial subtree below is the right sibling of
        // a pending node, or the left child of a zero node.
        let mut partial: Option<F> = None;
        let mut zero = backend.zero();
        for level in 0..self.depth {
            partial = match (self.pending[level].take(), partial) {
                (Some(left), Some(right)) => Some(backend.hash2(&left, &right)),
                (Some(left), None) => Some(backend.hash2(&left, &zero)),
                (None, Some(left)) => Some(backend.hash2(&left, &zero)),
                (None, None) => None,
            };
            if level + 1 < self.depth {
                zero = backend.hash2(&zero, &zero);
            }
        }
        partial
    }
}
