//! Code the voting contracts share: the base-proof checks of a ballot, the byte encodings, the two Merkle trees over a node
//! store, the log tags, the input entry type and the gate interface.
pub mod ballot;
pub mod constants;
pub mod gate;
pub mod hashing;
pub mod nodes;
pub mod tree;
pub mod types;
