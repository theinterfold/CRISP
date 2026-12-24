//! Content of the ROUND message of the voter-list program (`CRISPAztecListProgram`). KEY and ROOT are the shared
//! `key_content` / `root_content`.

use aztec::protocol::hash::sha256_to_field;
use crisp_aztec_lib::{constants::MESSAGE_ROUND, hashing::{put, word}};

/// ROUND: `sha256_to_field(abi.encode(1, roundId, numOptions, inputStart, inputEnd, inputLimit, censusRoot))`.
pub fn round_content(
    round_id: Field,
    num_options: Field,
    input_start: u64,
    input_end: u64,
    input_limit: u32,
    census_root: Field,
) -> Field {
    let words = [
        MESSAGE_ROUND,
        round_id,
        num_options,
        input_start as Field,
        input_end as Field,
        input_limit as Field,
        census_root,
    ];
    let mut encoded = [0; 224];
    for i in 0..7 {
        encoded = put(encoded, i * 32, word(words[i]));
    }
    sha256_to_field(encoded)
}
