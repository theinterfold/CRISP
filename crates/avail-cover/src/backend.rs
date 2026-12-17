// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

/// The primitives the cover is computed with: the two hashes and the BN254 scalar field with the
/// width-3 circom Poseidon. The guest uses OpenVM's accelerated implementations, hosts use plain
/// ones; both must agree bit for bit.
pub trait Backend {
    /// A BN254 scalar field element.
    type Field: Clone;

    /// SHA-256 of the concatenation of `parts`.
    fn sha256(parts: &[&[u8]]) -> [u8; 32];

    /// Keccak-256 (the Ethereum one, not SHA-3) of `data`.
    fn keccak256(data: &[u8]) -> [u8; 32];

    /// The element `0`.
    fn zero(&self) -> Self::Field;

    /// The element whose canonical big-endian encoding is `bytes`, or `None` when `bytes` is not
    /// below the modulus. The only way a value enters the field.
    fn field_from_be(&self, bytes: &[u8; 32]) -> Option<Self::Field>;

    /// Circom `Poseidon(2)` of `(left, right)`: width 3, 8 full and 57 partial rounds, `x^5`.
    fn hash2(&mut self, left: &Self::Field, right: &Self::Field) -> Self::Field;

    /// Equality as field elements. Where the representation can be unreduced, this is the check
    /// that enforces both operands reduced (OpenVM's `iseqmod`).
    fn eq(&self, a: &Self::Field, b: &Self::Field) -> bool;
}
