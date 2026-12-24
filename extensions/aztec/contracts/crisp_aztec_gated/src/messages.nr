//! Content of the ROUND message of the gated program (`CRISPAztecGatedProgram`).

use aztec::protocol::{hash::sha256_to_field, traits::ToField};
use crisp_aztec_lib::{constants::MESSAGE_ROUND, gate::{Gate, MAX_GATES}, hashing::{put, word}};

/// Content of the ROUND message `Interfold.request` sends from L1. Word 2 is the round id (`uint96(e3Id)`); the last twelve are
/// the four gates, three words each.
pub fn round_content(
    round_id: Field,
    num_options: Field,
    credits: Field,
    input_start: u64,
    input_end: u64,
    census_limit: u32,
    scope_hash: Field,
    gates: [Gate; MAX_GATES],
) -> Field {
    let words = [
        MESSAGE_ROUND,
        round_id,
        num_options,
        credits,
        input_start as Field,
        input_end as Field,
        census_limit as Field,
        scope_hash,
    ];
    let mut encoded = [0; 640];
    for i in 0..8 {
        encoded = put(encoded, i * 32, word(words[i]));
    }
    for i in 0..MAX_GATES {
        encoded = put(encoded, 256 + i * 96, word(gates[i].contract_address.to_field()));
        encoded = put(encoded, 288 + i * 96, word(gates[i].selector));
        encoded = put(encoded, 320 + i * 96, word(gates[i].config));
    }
    sha256_to_field(encoded)
}
