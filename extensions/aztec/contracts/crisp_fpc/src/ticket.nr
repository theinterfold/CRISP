// The voucher ("ticket") a voter's account presents to `CrispFpc.sponsor`, and the rules a sponsored transaction's gas
// settings must meet. Both are pure functions so that the unit tests below and the SDK's signer pin them.

use crate::types::Policy;
use aztec::protocol::{
    abis::gas_settings::GasSettings,
    address::AztecAddress,
    traits::ToField,
};
use crisp_aztec_lib::hashing::{put, word};
use poseidon::poseidon2::Poseidon2;
use sha256::digest as sha256_digest;

/// `"crisp-fpc-ticket-v2"` as a big-endian integer: the first word of a ticket's preimage.
pub global TICKET_TAG: Field = 0x63726973702d6670632d7469636b65742d7632;
/// Domain of the nullifier that marks a ticket spent.
pub global TICKET_NULLIFIER_DOMAIN: Field = 0x63726973702d6670632d6e756c6c;

pub global TICKET_WORDS: u32 = 9;

/// What the voucher signer signs: `sha256` of nine 32-byte big-endian words,
///
/// ```text
/// TICKET_TAG ‖ fpc address ‖ L1 chain id ‖ rollup version ‖ account address ‖ ticket id ‖ expires_at ‖ max_l2_gas ‖ max_da_gas
/// ```
///
/// A ticket is for one fee payer, on one network, for one account (the `msg_sender` of `sponsor`), once (`ticket_id`),
/// until `expires_at` (a unix timestamp in seconds), for a transaction whose gas limits are at most `max_l2_gas` and
/// `max_da_gas`: the issuer sizes each ticket to the action it sponsors.
pub fn ticket_digest(
    fpc: AztecAddress,
    chain_id: Field,
    version: Field,
    account: AztecAddress,
    ticket_id: Field,
    expires_at: u64,
    max_l2_gas: u32,
    max_da_gas: u32,
) -> [u8; 32] {
    let mut preimage = [0; 32 * TICKET_WORDS];
    let words = [
        TICKET_TAG,
        fpc.to_field(),
        chain_id,
        version,
        account.to_field(),
        ticket_id,
        expires_at as Field,
        max_l2_gas as Field,
        max_da_gas as Field,
    ];
    for i in 0..TICKET_WORDS {
        preimage = put(preimage, 32 * i, word(words[i]));
    }
    sha256_digest(preimage)
}

/// The nullifier that marks `ticket_id` spent (the kernel silos it by the fee payer's address).
pub fn ticket_nullifier(ticket_id: Field) -> Field {
    Poseidon2::hash([TICKET_NULLIFIER_DOMAIN, ticket_id], 2)
}

/// Fails unless the transaction's gas limits stay within the ticket's.
pub fn assert_within_ticket(gas: GasSettings, max_l2_gas: u32, max_da_gas: u32) {
    assert(gas.gas_limits.l2_gas <= max_l2_gas, "l2 gas limit above the ticket");
    assert(gas.gas_limits.da_gas <= max_da_gas, "da gas limit above the ticket");
}

/// Fails unless the transaction's gas settings stay within the policy.
pub fn assert_within_policy(gas: GasSettings, policy: Policy) {
    assert(gas.gas_limits.l2_gas <= policy.max_l2_gas, "l2 gas limit above the policy");
    assert(gas.gas_limits.da_gas <= policy.max_da_gas, "da gas limit above the policy");
    // Nothing runs in teardown (the FPC has no teardown call), so any teardown allowance is pure exposure.
    assert_eq(gas.teardown_gas_limits.l2_gas, 0, "teardown gas limits must be zero");
    assert_eq(gas.teardown_gas_limits.da_gas, 0, "teardown gas limits must be zero");
    assert(gas.max_fees_per_gas.fee_per_l2_gas <= policy.max_fee_per_l2_gas, "l2 gas fee above the policy");
    assert(gas.max_fees_per_gas.fee_per_da_gas <= policy.max_fee_per_da_gas, "da gas fee above the policy");
    assert(
        gas.max_priority_fees_per_gas.fee_per_l2_gas <= policy.max_priority_fee_per_l2_gas,
        "l2 priority fee above the policy",
    );
    assert(
        gas.max_priority_fees_per_gas.fee_per_da_gas <= policy.max_priority_fee_per_da_gas,
        "da priority fee above the policy",
    );
}

mod test {
    use super::{ticket_digest, ticket_nullifier};
    use aztec::protocol::{address::AztecAddress, traits::FromField};

    /// The same value `feeTicketDigest` of the SDK gives for these inputs (`sdk/tests/fpc.test.ts`).
    #[test]
    fn digest_matches_the_sdk() {
        let digest = ticket_digest(
            AztecAddress::from_field(0x1111),
            11155111,
            679261766,
            AztecAddress::from_field(0x2222),
            0x33,
            1900000000,
            5000000,
            8192,
        );
        let expected: [u8; 32] = [
            0xa6, 0x06, 0x95, 0x23, 0x96, 0x76, 0x0c, 0xd9, 0x94, 0x85, 0xff, 0xd5, 0xc3, 0xd2, 0xb3, 0xc2, 0x45, 0x1b,
            0x40, 0x43, 0x77, 0x28, 0x3c, 0x6b, 0x41, 0x26, 0x73, 0x8a, 0xb7, 0xc9, 0xb6, 0xa2,
        ];
        assert_eq(digest, expected);
    }

    #[test]
    fn digest_binds_every_field() {
        let fpc = AztecAddress::from_field(0x1111);
        let account = AztecAddress::from_field(0x2222);
        let base = ticket_digest(fpc, 1, 2, account, 3, 4, 5, 6);
        assert(base != ticket_digest(AztecAddress::from_field(0x1112), 1, 2, account, 3, 4, 5, 6));
        assert(base != ticket_digest(fpc, 9, 2, account, 3, 4, 5, 6));
        assert(base != ticket_digest(fpc, 1, 9, account, 3, 4, 5, 6));
        assert(base != ticket_digest(fpc, 1, 2, AztecAddress::from_field(0x2223), 3, 4, 5, 6));
        assert(base != ticket_digest(fpc, 1, 2, account, 9, 4, 5, 6));
        assert(base != ticket_digest(fpc, 1, 2, account, 3, 9, 5, 6));
        assert(base != ticket_digest(fpc, 1, 2, account, 3, 4, 9, 6));
        assert(base != ticket_digest(fpc, 1, 2, account, 3, 4, 5, 9));
    }

    #[test]
    fn nullifier_is_per_ticket() {
        assert(ticket_nullifier(1) != ticket_nullifier(2));
        assert(ticket_nullifier(1) != 1);
    }
}
