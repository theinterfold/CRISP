// TXE tests of `CrispAztecList`: what differs from `CrispAztec`, whose tests cover the parent and last-seen rules of the ballot
// path the two share. TXE does not run proof verification, so a ballot proved against another list is refused only on a real
// network (`cast` puts the round's own root in the proof's public inputs).

use crate::base_fixture::{CRISP_VK, CRISP_VK_HASH, ENCRYPTION_VK, ENCRYPTION_VK_HASH};
use crate::vectors::{
    APPEND_INPUT_ROOT, Cast, DOMAIN_SEPARATOR, FIRST_BALLOT, OTHER_SLOT_FIRST, REVOTE, SECOND_REVOTE, SHORT_LIVED, SIGNER_X,
    SIGNER_Y, SLOT_1, WRONG_SIGNER,
};
use aztec::{
    protocol::{address::{AztecAddress, EthAddress}, traits::FromField},
    test::helpers::test_environment::TestEnvironment,
};
use crisp_aztec_lib::{ballot::ENCRYPTION_PUBLIC_INPUTS, hashing::key_content, types::InputEntry};
use crisp_aztec_list::{CrispAztecList, messages::round_content, types::{Config, RoundConfig}};

global ROUND_ID: Field = 7;
global NUM_OPTIONS: Field = 3;
global L1_PROGRAM: EthAddress = EthAddress::from_field(0x1111111111111111111111111111111111111111);
global INTERFOLD: EthAddress = EthAddress::from_field(0xdfa59d66c173a00643ebe80e172af5a8cf244b30);
// After the TXE clock (it starts at the wall-clock time); `SHORT_LIVED` expires inside the window, the other vectors after it.
global T0: u64 = SHORT_LIVED.expires_at - 5000;
global INPUT_START: u64 = T0 + 100;
global INPUT_END: u64 = T0 + 10000;
global LIMIT: u32 = 65536;
global CENSUS_ROOT: Field = 10171667482734343676250457260355035862904278849176822140610980340878992347210;
global KEEPER: AztecAddress = AztecAddress::from_field(0xbee);

unconstrained fn deploy() -> (TestEnvironment, AztecAddress) {
    let mut env = TestEnvironment::new();
    let deployer = env.create_light_account();
    let list = env.deploy("@crisp_aztec_list/CrispAztecList").with_public_initializer(
        deployer,
        CrispAztecList::interface().constructor(
            L1_PROGRAM,
            INTERFOLD,
            DOMAIN_SEPARATOR,
            DOMAIN_SEPARATOR,
            SIGNER_X,
            SIGNER_Y,
            ENCRYPTION_VK_HASH,
            CRISP_VK_HASH,
        ),
    );
    env.mine_block_at(T0);
    (env, list)
}

/// Sends the ROUND message with `sent_root` and opens the round with `opened_root`.
unconstrained fn open_round(
    env: TestEnvironment,
    list: AztecAddress,
    sent_root: Field,
    opened_root: Field,
    limit: u32,
    sender: EthAddress,
) {
    let leaf_index = env.send_l1_to_l2_message(
        round_content(ROUND_ID, NUM_OPTIONS, INPUT_START, INPUT_END, limit, sent_root),
        0,
        sender,
        list,
    );
    let keeper = KEEPER;
    let _ = env.call_public(
        keeper,
        CrispAztecList::at(list).open_round(ROUND_ID, NUM_OPTIONS, INPUT_START, INPUT_END, limit, opened_root, leaf_index),
    );
}

fn encryption_inputs() -> [Field; ENCRYPTION_PUBLIC_INPUTS] {
    [0x1001, 0x1002, 0x1003]
}

unconstrained fn open_for_casting(limit: u32) -> (TestEnvironment, AztecAddress, AztecAddress) {
    let (mut env, list) = deploy();
    open_round(env, list, CENSUS_ROOT, CENSUS_ROOT, limit, L1_PROGRAM);
    let key = encryption_inputs()[0];
    let leaf_index = env.send_l1_to_l2_message(key_content(ROUND_ID, key), 0, L1_PROGRAM, list);
    let keeper = KEEPER;
    let _ = env.call_public(keeper, CrispAztecList::at(list).publish_key(ROUND_ID, key, leaf_index));
    let voter = env.create_light_account();
    env.mine_block_at(INPUT_START);
    (env, list, voter)
}

unconstrained fn cast(env: TestEnvironment, list: AztecAddress, from: AztecAddress, c: Cast) {
    env.call_private(
        from,
        CrispAztecList::at(list).cast(
            ROUND_ID,
            ENCRYPTION_VK,
            [0; 410],
            encryption_inputs(),
            CRISP_VK,
            [0; 410],
            c.slot,
            c.ct_commitment,
            c.encrypted_vote_hash,
            c.parent_index_plus_one,
            c.last_seen_plus_one,
            c.prev_commitment,
            c.expires_at,
            c.signature,
        ),
    );
}

#[test]
fn round_content_matches_the_l1_layout() {
    // sha256(abi.encode(1, 7, 3, 1700000000, 1700003600, 65536, CENSUS_ROOT)), first 31 bytes.
    assert_eq(
        round_content(ROUND_ID, 3, 1700000000, 1700003600, 65536, CENSUS_ROOT),
        182164812019054131754673566397348046788012799548868593532335989945901769007,
    );
}

#[test]
unconstrained fn constructor_stores_the_configuration() {
    let (env, list) = deploy();
    let config: Config = env.execute_utility(CrispAztecList::at(list).get_config());
    assert_eq(config.l1_program, L1_PROGRAM);
    assert_eq(config.interfold, INTERFOLD);
    assert_eq(config.encryption_vk_hash, ENCRYPTION_VK_HASH);
    assert_eq(config.crisp_vk_hash, CRISP_VK_HASH);
}

#[test]
unconstrained fn open_round_stores_the_list_root_of_the_message() {
    let (env, list) = deploy();
    open_round(env, list, CENSUS_ROOT, CENSUS_ROOT, LIMIT, L1_PROGRAM);
    let round: RoundConfig = env.execute_utility(CrispAztecList::at(list).get_round(ROUND_ID));
    assert_eq(round.census_root, CENSUS_ROOT);
    assert_eq(round.num_options, NUM_OPTIONS);
    assert_eq(round.input_start, INPUT_START);
    assert_eq(round.input_end, INPUT_END);
    assert_eq(round.input_limit, LIMIT);
}

// Anyone may open a round, so the list must be the one L1 sent.
#[test(should_fail)]
unconstrained fn open_round_rejects_another_list_root() {
    let (env, list) = deploy();
    open_round(env, list, CENSUS_ROOT, CENSUS_ROOT + 1, LIMIT, L1_PROGRAM);
}

#[test(should_fail)]
unconstrained fn open_round_rejects_a_message_from_another_sender() {
    let (env, list) = deploy();
    open_round(env, list, CENSUS_ROOT, CENSUS_ROOT, LIMIT, INTERFOLD);
}

#[test(should_fail_with = "empty census root")]
unconstrained fn open_round_rejects_an_empty_list_root() {
    let (env, list) = deploy();
    open_round(env, list, 0, 0, LIMIT, L1_PROGRAM);
}

#[test(should_fail)]
unconstrained fn a_round_opens_once() {
    let (env, list) = deploy();
    open_round(env, list, CENSUS_ROOT, CENSUS_ROOT, LIMIT, L1_PROGRAM);
    open_round(env, list, CENSUS_ROOT + 1, CENSUS_ROOT + 1, LIMIT, L1_PROGRAM);
}

#[test]
unconstrained fn casts_build_the_input_tree_the_l1_program_builds() {
    let (env, list, voter) = open_for_casting(LIMIT);
    cast(env, list, voter, FIRST_BALLOT);
    cast(env, list, voter, REVOTE);
    cast(env, list, voter, SECOND_REVOTE);

    assert_eq(env.execute_utility(CrispAztecList::at(list).get_input_count(ROUND_ID)), 3);
    let entry: InputEntry = env.execute_utility(CrispAztecList::at(list).get_input(ROUND_ID, 1));
    assert_eq(entry.slot, SLOT_1);
    assert_eq(entry.commitment, REVOTE.ct_commitment);

    env.mine_block_at(INPUT_END);
    let root = env.call_public(voter, CrispAztecList::at(list).close_round(ROUND_ID));
    assert_eq(root, APPEND_INPUT_ROOT);
}

// The limit is what keeps a total below the plaintext modulus: a list's size is not known to the contracts.
#[test]
unconstrained fn a_round_takes_inputs_up_to_its_limit() {
    let (env, list, voter) = open_for_casting(2);
    cast(env, list, voter, FIRST_BALLOT);
    cast(env, list, voter, OTHER_SLOT_FIRST);
    assert_eq(env.execute_utility(CrispAztecList::at(list).get_input_count(ROUND_ID)), 2);
}

#[test(should_fail_with = "input limit reached")]
unconstrained fn a_round_refuses_inputs_above_its_limit() {
    let (env, list, voter) = open_for_casting(1);
    cast(env, list, voter, FIRST_BALLOT);
    cast(env, list, voter, REVOTE);
}

#[test(should_fail_with = "last seen input is not the slot head")]
unconstrained fn a_ballot_cannot_be_replayed() {
    let (env, list, voter) = open_for_casting(LIMIT);
    cast(env, list, voter, FIRST_BALLOT);
    cast(env, list, voter, FIRST_BALLOT);
}

#[test(should_fail_with = "input already committed")]
unconstrained fn an_attested_input_cannot_be_re_sent_with_a_fresh_guard() {
    let (env, list, voter) = open_for_casting(LIMIT);
    cast(env, list, voter, FIRST_BALLOT);
    let mut again = FIRST_BALLOT;
    again.last_seen_plus_one = 1;
    cast(env, list, voter, again);
}

#[test(should_fail_with = "invalid availability attestation")]
unconstrained fn cast_rejects_an_attestation_from_another_signer() {
    let (env, list, voter) = open_for_casting(LIMIT);
    cast(env, list, voter, WRONG_SIGNER);
}

#[test(should_fail_with = "availability attestation expired")]
unconstrained fn cast_rejects_an_expired_attestation() {
    let (env, list, voter) = open_for_casting(LIMIT);
    env.mine_block_at(SHORT_LIVED.expires_at + 1);
    cast(env, list, voter, SHORT_LIVED);
}

#[test(should_fail_with = "outside the input window")]
unconstrained fn cast_rejects_a_ballot_after_the_window() {
    let (env, list, voter) = open_for_casting(LIMIT);
    env.mine_block_at(INPUT_END);
    cast(env, list, voter, FIRST_BALLOT);
}

#[test(should_fail_with = "input window still open")]
unconstrained fn close_round_waits_for_the_window() {
    let (env, list, voter) = open_for_casting(LIMIT);
    let _ = env.call_public(voter, CrispAztecList::at(list).close_round(ROUND_ID));
}
