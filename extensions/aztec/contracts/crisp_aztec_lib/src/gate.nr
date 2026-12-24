//! The interface between a voting contract (`CrispAztecGated`) and the gates that decide who may register for a round.
//!
//! A gate is any Aztec contract with a private function of this signature, whatever its name:
//!
//! ```noir
//! #[external("private")]
//! fn check(round_id: Field, scope_hash: Field, account: AztecAddress, slot: Field, config: Field)
//! ```
//!
//! It returns if `account` may register the voting key `slot`, and fails otherwise. `config` is the gate's own setting for the
//! round: one field, so a gate with more settings takes a hash of them. A round names up to `MAX_GATES` gates and a voter
//! passes all of them in one private transaction.
//!
//! What the caller guarantees: `account` sends the transaction, and `scope_hash` belongs to this round alone. Everything else
//! is the gate's: a voting key is free to make, so a round is only as strong as its gate that lets a credential through once.
//! Such a gate pushes a nullifier over the credential, the round and `msg_sender` (the voting contract): two voting contracts
//! may use the same round id. Include `config` if a round may name the gate twice.

use aztec::protocol::{address::AztecAddress, traits::{Deserialize, Packable, Serialize}};
use poseidon::poseidon2::Poseidon2;

/// The most gates a round can name. Each one a voter passes adds a function call to the registration's proof.
pub global MAX_GATES: u32 = 4;

/// A gate of a round. A zero address marks an unused entry.
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct Gate {
    pub contract_address: AztecAddress,
    /// The selector of the function above.
    pub selector: Field,
    pub config: Field,
}

/// `"crisp gate"`
global CAPSULE_DOMAIN: Field = 0x63726973702067617465;

/// Where a gate finds what a voter hands it for `config` (a capsule scoped to the voter's account), so a round can name one
/// gate twice with two settings.
pub fn capsule_slot(config: Field) -> Field {
    Poseidon2::hash([CAPSULE_DOMAIN, config], 2)
}
