// TXE tests of `CrispAztecGated` and the gates of this repository: who may register. The ballot path is `CrispAztec`'s, whose
// tests cover it; one test here runs it to the end.

use crate::{age_proof, bind_proof, committee_key, encryption_inputs, INTERFOLD, KEEPER, L1_PROGRAM, T0, DAY, ZKPASSPORT_VERSION};
use crate::base_fixture::{CRISP_VK, CRISP_VK_HASH, ENCRYPTION_VK, ENCRYPTION_VK_HASH};
use crate::gated_vectors::{sign, Wallet, WALLET_1, WALLET_2};
use crate::vectors::{CENSUS_LEAVES, DOMAIN_SEPARATOR, FIRST_BALLOT, SIGNER_X, SIGNER_Y, SLOT_1, SLOT_2};
use aztec::{
    oracle::capsules,
    protocol::{
        abis::function_selector::FunctionSelector,
        address::AztecAddress,
        traits::{Empty, FromField, ToField},
    },
    test::helpers::test_environment::TestEnvironment,
};
use crisp_aztec_gated::{CrispAztecGated, messages::round_content, types::RoundConfig};
use crisp_aztec_lib::{gate::{capsule_slot, Gate, MAX_GATES}, hashing::{key_content, to_halves}};
use crisp_gate_id::{CrispGateId, types::Rules};
use crisp_gate_list::{CrispGateList, registration::{registration_digest, Witness}};
use poseidon::poseidon::bn254::hash_2;
use zkpassport::{
    constants::PROOF_CAPSULE_SLOT,
    fixtures::proof::{
        AGE_FIXTURE_CERT_ROOT, AGE_FIXTURE_CIRCUIT_ROOT, AGE_FIXTURE_CURRENT_DATE, AGE_FIXTURE_VK_HASH,
    },
};
use zkpassport_aztec_verifier::verify::scope_hash;
use zkpassport_registry_contract::local_network_registry::{
    deploy_local_network_registry, LOCAL_NETWORK_REGISTRY_ADDRESS, seed_local_network_registry,
};

global ROUND_ID: Field = 7;
global NUM_OPTIONS: Field = 3;
global CREDITS: Field = 100;
global INPUT_START: u64 = T0 + 100;
global INPUT_END: u64 = T0 + 10000;
global LIMIT: u32 = 65536;
// The ZKPassport fixture's proof was made for the empty scope.
global SCOPE: Field = 0;
global DIGEST: [u8; 32] = [
    0xd3, 0x67, 0x5d, 0x7f, 0xd1, 0xe1, 0xb6, 0x0a, 0xa8, 0xdd, 0xcf, 0x0d, 0x50, 0x27, 0x22, 0xfb,
    0xe1, 0xaf, 0x32, 0xdb, 0x84, 0xb1, 0xd3, 0xc5, 0x3b, 0x8e, 0x47, 0x11, 0xb4, 0x30, 0xef, 0xc2,
];

/// The contracts of a round, and two voters' Aztec accounts.
struct Setup {
    env: TestEnvironment,
    crisp: AztecAddress,
    id: AztecAddress,
    list: AztecAddress,
    example: AztecAddress,
    voter: AztecAddress,
    other: AztecAddress,
}

unconstrained fn setup_with(allow_mock_documents: bool) -> Setup {
    let mut env = TestEnvironment::new();
    let _ = deploy_local_network_registry(&mut env, "@zkpassport_registry_contract/ZKPassportRegistry");
    seed_local_network_registry(
        &mut env,
        ZKPASSPORT_VERSION,
        AGE_FIXTURE_CERT_ROOT,
        AGE_FIXTURE_CIRCUIT_ROOT,
        AGE_FIXTURE_VK_HASH,
        AGE_FIXTURE_CURRENT_DATE - 100,
    );
    let deployer = env.create_light_account();
    let voter = env.create_light_account();
    let other = env.create_light_account();
    let crisp = env.deploy("@crisp_aztec_gated/CrispAztecGated").with_public_initializer(
        deployer,
        CrispAztecGated::interface().constructor(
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
    let id = env.deploy("@crisp_gate_id/CrispGateId").with_public_initializer(
        deployer,
        CrispGateId::interface().constructor(
            scope_hash("example.com"),
            ZKPASSPORT_VERSION,
            7 * DAY,
            LOCAL_NETWORK_REGISTRY_ADDRESS,
            allow_mock_documents,
        ),
    );
    let list = env.deploy("@crisp_gate_list/CrispGateList").without_initializer();
    let example = env.deploy("@crisp_gate_example/CrispGateExample").without_initializer();
    env.mine_block_at(T0);
    Setup { env, crisp, id, list, example, voter, other }
}

unconstrained fn setup() -> Setup {
    setup_with(true)
}

// ---------------------------------------------------------------------------------------------------------------------
// Gates of a round
// ---------------------------------------------------------------------------------------------------------------------

unconstrained fn check() -> Field {
    FunctionSelector::from_signature("check(Field,Field,(Field),Field,Field)").to_field()
}

unconstrained fn check_age() -> Field {
    FunctionSelector::from_signature("check_age(Field,Field,(Field),Field,Field)").to_field()
}

unconstrained fn no_gate() -> Gate {
    Gate { contract_address: AztecAddress::zero(), selector: 0, config: 0 }
}

unconstrained fn one(gate: Gate) -> [Gate; MAX_GATES] {
    [gate, no_gate(), no_gate(), no_gate()]
}

unconstrained fn two(first: Gate, second: Gate) -> [Gate; MAX_GATES] {
    [first, second, no_gate(), no_gate()]
}

/// The root of the list of the two test wallets. It is the tree `list_path` walks.
fn list_root() -> Field {
    hash_2([hash_2([WALLET_1.address, 1]), hash_2([WALLET_2.address, 1])])
}

unconstrained fn list_gate(s: Setup) -> Gate {
    Gate { contract_address: s.list, selector: check(), config: list_root() }
}

unconstrained fn example_gate(s: Setup, account: AztecAddress) -> Gate {
    Gate { contract_address: s.example, selector: check(), config: account.to_field() }
}

fn no_rules() -> Rules {
    Rules { min_age: 0, allow_mock_documents: false, nationality_mode: 0, nationality_commitment: 0 }
}

fn adults() -> Rules {
    Rules { min_age: 18, allow_mock_documents: false, nationality_mode: 0, nationality_commitment: 0 }
}

fn mock_documents() -> Rules {
    Rules { min_age: 0, allow_mock_documents: true, nationality_mode: 0, nationality_commitment: 0 }
}

unconstrained fn id_gate_with(s: Setup, rules: Rules, selector: Field) -> Gate {
    Gate { contract_address: s.id, selector, config: rules.hash() }
}

unconstrained fn id_gate(s: Setup) -> Gate {
    id_gate_with(s, no_rules(), check())
}

unconstrained fn send_round(s: Setup, gates: [Gate; MAX_GATES]) -> Field {
    s.env.send_l1_to_l2_message(
        round_content(ROUND_ID, NUM_OPTIONS, CREDITS, INPUT_START, INPUT_END, LIMIT, SCOPE, gates),
        0,
        L1_PROGRAM,
        s.crisp,
    )
}

unconstrained fn open_sent(s: Setup, gates: [Gate; MAX_GATES], leaf_index: Field) {
    let _ = s.env.call_public(
        KEEPER,
        CrispAztecGated::at(s.crisp).open_round(
            ROUND_ID,
            NUM_OPTIONS,
            CREDITS,
            INPUT_START,
            INPUT_END,
            LIMIT,
            SCOPE,
            gates,
            leaf_index,
        ),
    );
}

unconstrained fn open(s: Setup, gates: [Gate; MAX_GATES]) {
    open_sent(s, gates, send_round(s, gates));
}

// ---------------------------------------------------------------------------------------------------------------------
// What a voter hands the gates
// ---------------------------------------------------------------------------------------------------------------------

unconstrained fn give_id(s: Setup, voter: AztecAddress, document: Field, rules: Rules) {
    let id = s.id;
    let blob = bind_proof(voter, document);
    let slot = capsule_slot(rules.hash());
    s.env.utility_context_at(id, |_| {
        capsules::store(id, PROOF_CAPSULE_SLOT, blob, voter);
        capsules::store(id, slot, rules, voter);
    });
}

/// The proof of an adult, for `adults`.
unconstrained fn give_age_id(s: Setup, voter: AztecAddress) {
    let id = s.id;
    let blob = age_proof(voter, 0);
    let slot = capsule_slot(adults().hash());
    s.env.utility_context_at(id, |_| {
        capsules::store(id, PROOF_CAPSULE_SLOT, blob, voter);
        capsules::store(id, slot, adults(), voter);
    });
}

/// `wallet` of the test list signs for `slot` and `account`; the capsule goes to `voter`.
unconstrained fn give_signature(
    s: Setup,
    voter: AztecAddress,
    wallet: Wallet,
    slot: Field,
    account: AztecAddress,
    voting_contract: AztecAddress,
    round_id: Field,
) {
    let chain_id = s.env.private_context(|context| context.chain_id());
    let digest = registration_digest(chain_id, voting_contract, round_id, slot, account);
    let (signature_r, signature_s) = sign(wallet, digest);
    let first = wallet.key == 1;
    let mut path = [false; 20];
    path[0] = !first;
    let mut siblings = [0; 20];
    siblings[0] = hash_2([if first { WALLET_2.address } else { WALLET_1.address }, 1]);
    let witness = Witness {
        depth: 1,
        path,
        siblings,
        public_key_x: to_halves(wallet.public_key_x),
        public_key_y: to_halves(wallet.public_key_y),
        signature_r,
        signature_s,
    };
    let list = s.list;
    let capsule = capsule_slot(list_root());
    s.env.utility_context_at(list, |_| { capsules::store(list, capsule, witness, voter); });
}

unconstrained fn give_wallet(s: Setup, voter: AztecAddress, wallet: Wallet, slot: Field) {
    give_signature(s, voter, wallet, slot, voter, s.crisp, ROUND_ID);
}

unconstrained fn register(s: Setup, voter: AztecAddress, slot: Field) {
    s.env.call_private(voter, CrispAztecGated::at(s.crisp).register(ROUND_ID, slot));
}

unconstrained fn registered(s: Setup) -> u32 {
    s.env.execute_utility(CrispAztecGated::at(s.crisp).get_census_count(ROUND_ID))
}

// ---------------------------------------------------------------------------------------------------------------------
// Rounds
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn round_content_matches_the_l1_layout() {
    // sha256(abi.encode(1, 7, 3, 100, 1700000000, 1700003600, 65536, 5, 0xa1, 0xb1, 0xc1, 0xa2, 0xb2, 0xc2, 0 (6 times))),
    // first 31 bytes.
    let none = Gate { contract_address: AztecAddress::from_field(0), selector: 0, config: 0 };
    let gates = [
        Gate { contract_address: AztecAddress::from_field(0xa1), selector: 0xb1, config: 0xc1 },
        Gate { contract_address: AztecAddress::from_field(0xa2), selector: 0xb2, config: 0xc2 },
        none,
        none,
    ];
    assert_eq(
        round_content(7, 3, 100, 1700000000, 1700003600, 65536, 5, gates),
        87075023613664355667951050362291631873488649599332947164476726439422516615,
    );
}

#[test]
unconstrained fn open_round_stores_the_gates_of_the_message() {
    let s = setup();
    let gates = two(id_gate(s), list_gate(s));
    open(s, gates);
    let round: RoundConfig = s.env.execute_utility(CrispAztecGated::at(s.crisp).get_round(ROUND_ID));
    assert_eq(round.gates, gates);
    assert_eq(round.credits, CREDITS);
    assert_eq(round.census_limit, LIMIT);
}

// Anyone may open a round, so the gates must be the ones L1 sent.
#[test(should_fail)]
unconstrained fn open_round_rejects_other_gates() {
    let s = setup();
    let leaf_index = send_round(s, two(id_gate(s), list_gate(s)));
    open_sent(s, one(id_gate(s)), leaf_index);
}

#[test(should_fail_with = "round has no gate")]
unconstrained fn open_round_rejects_a_round_without_a_gate() {
    let s = setup();
    open_sent(s, one(no_gate()), 0);
}

#[test(should_fail_with = "a gate cannot be this contract")]
unconstrained fn open_round_rejects_the_voting_contract_as_a_gate() {
    let s = setup();
    open_sent(s, one(Gate { contract_address: s.crisp, selector: check(), config: 0 }), 0);
}

// ---------------------------------------------------------------------------------------------------------------------
// ID and list together
// ---------------------------------------------------------------------------------------------------------------------

#[test]
unconstrained fn a_voter_with_an_id_and_a_listed_wallet_registers_and_votes() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    let key = committee_key();
    let leaf_index = s.env.send_l1_to_l2_message(key_content(ROUND_ID, key), 0, L1_PROGRAM, s.crisp);
    let _ = s.env.call_public(KEEPER, CrispAztecGated::at(s.crisp).publish_key(ROUND_ID, key, leaf_index));

    give_id(s, s.voter, 0, no_rules());
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    assert_eq(registered(s), 1);
    let root = s.env.execute_utility(CrispAztecGated::at(s.crisp).get_census_root(ROUND_ID));
    // The census is `CrispAztec`'s, so the ballot circuits are too.
    assert_eq(root, CENSUS_LEAVES[0]);

    s.env.mine_block_at(INPUT_START);
    let c = FIRST_BALLOT;
    s.env.call_private(
        s.voter,
        CrispAztecGated::at(s.crisp).cast(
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
            root,
            c.expires_at,
            c.signature,
        ),
    );
    assert_eq(s.env.execute_utility(CrispAztecGated::at(s.crisp).get_input_count(ROUND_ID)), 1);
    s.env.mine_block_at(INPUT_END);
    let _ = s.env.call_public(KEEPER, CrispAztecGated::at(s.crisp).close_round(ROUND_ID));
}

#[test]
unconstrained fn two_voters_register() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    give_id(s, s.voter, 0, no_rules());
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    give_id(s, s.other, 1, no_rules());
    give_wallet(s, s.other, WALLET_2, SLOT_2);
    register(s, s.other, SLOT_2);
    assert_eq(registered(s), 2);
}

#[test(should_fail_with = "missing voter list capsule")]
unconstrained fn an_id_alone_is_not_enough() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    give_id(s, s.voter, 0, no_rules());
    register(s, s.voter, SLOT_1);
}

#[test(should_fail_with = "missing ID rules capsule")]
unconstrained fn a_listed_wallet_alone_is_not_enough() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
}

// One person, two listed wallets.
#[test(should_fail)]
unconstrained fn a_document_registers_once() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    give_id(s, s.voter, 0, no_rules());
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    give_id(s, s.other, 0, no_rules());
    give_wallet(s, s.other, WALLET_2, SLOT_2);
    register(s, s.other, SLOT_2);
}

// One listed wallet, two people.
#[test(should_fail)]
unconstrained fn a_wallet_registers_once() {
    let s = setup();
    open(s, two(id_gate(s), list_gate(s)));
    give_id(s, s.voter, 0, no_rules());
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    give_id(s, s.other, 1, no_rules());
    give_wallet(s, s.other, WALLET_1, SLOT_2);
    register(s, s.other, SLOT_2);
}

#[test(should_fail_with = "slot already registered")]
unconstrained fn a_voting_key_registers_once() {
    let s = setup();
    open(s, one(list_gate(s)));
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    give_wallet(s, s.other, WALLET_2, SLOT_1);
    register(s, s.other, SLOT_1);
}

// ---------------------------------------------------------------------------------------------------------------------
// The list gate
// ---------------------------------------------------------------------------------------------------------------------

#[test(should_fail_with = "address not on the voter list")]
unconstrained fn the_list_gate_rejects_an_unlisted_wallet() {
    let s = setup();
    open(s, one(list_gate(s)));
    // Wallet 2 with wallet 1's place in the tree.
    let wallet = WALLET_2;
    let chain_id = s.env.private_context(|context| context.chain_id());
    let digest = registration_digest(chain_id, s.crisp, ROUND_ID, SLOT_1, s.voter);
    let (signature_r, signature_s) = sign(wallet, digest);
    let mut siblings = [0; 20];
    siblings[0] = hash_2([WALLET_2.address, 1]);
    let witness = Witness {
        depth: 1,
        path: [false; 20],
        siblings,
        public_key_x: to_halves(wallet.public_key_x),
        public_key_y: to_halves(wallet.public_key_y),
        signature_r,
        signature_s,
    };
    let list = s.list;
    let voter = s.voter;
    let capsule = capsule_slot(list_root());
    s.env.utility_context_at(list, |_| { capsules::store(list, capsule, witness, voter); });
    register(s, s.voter, SLOT_1);
}

#[test(should_fail_with = "invalid voter signature")]
unconstrained fn the_list_gate_rejects_a_signature_for_another_voting_key() {
    let s = setup();
    open(s, one(list_gate(s)));
    give_wallet(s, s.voter, WALLET_1, SLOT_2);
    register(s, s.voter, SLOT_1);
}

// Whoever sees a signature cannot spend it from another account.
#[test(should_fail_with = "invalid voter signature")]
unconstrained fn the_list_gate_rejects_a_signature_for_another_account() {
    let s = setup();
    open(s, one(list_gate(s)));
    give_signature(s, s.other, WALLET_1, SLOT_1, s.voter, s.crisp, ROUND_ID);
    register(s, s.other, SLOT_1);
}

#[test(should_fail_with = "invalid voter signature")]
unconstrained fn the_list_gate_rejects_a_signature_for_another_round() {
    let s = setup();
    open(s, one(list_gate(s)));
    give_signature(s, s.voter, WALLET_1, SLOT_1, s.voter, s.crisp, ROUND_ID + 1);
    register(s, s.voter, SLOT_1);
}

#[test(should_fail_with = "invalid voter signature")]
unconstrained fn the_list_gate_rejects_a_signature_for_another_voting_contract() {
    let s = setup();
    open(s, one(list_gate(s)));
    give_signature(s, s.voter, WALLET_1, SLOT_1, s.voter, s.id, ROUND_ID);
    register(s, s.voter, SLOT_1);
}

/// A gate is open to any caller. What one caller uses up must stay usable for another with the same round id, or anyone could
/// block a voter by replaying its signature.
#[test]
unconstrained fn a_gate_called_by_another_contract_leaves_the_round_alone() {
    let s = setup();
    open(s, one(list_gate(s)));
    // The voter's own account stands for the other voting contract.
    give_signature(s, s.voter, WALLET_1, SLOT_1, s.voter, s.voter, ROUND_ID);
    s.env.call_private(s.voter, CrispGateList::at(s.list).check(ROUND_ID, SCOPE, s.voter, SLOT_1, list_root()));
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    assert_eq(registered(s), 1);
}

#[test]
fn the_registration_digest_matches_the_wallets() {
    // viem `hashTypedData` of the same message on chain 11155111.
    let digest = registration_digest(
        11155111,
        AztecAddress::from_field(0xc0),
        7,
        SLOT_1,
        AztecAddress::from_field(0xacc0),
    );
    assert_eq(digest, DIGEST);
}

// ---------------------------------------------------------------------------------------------------------------------
// The ID gate
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_id_gate_hashes_the_rules_like_the_sdk() {
    // `idRulesHash` of the SDK's test, for a minimum age of 18.
    assert_eq(adults().hash(), 8764271505916685674895254306629289072329517379890468525285713693838479379178);
}

#[test]
unconstrained fn the_id_gate_accepts_a_proof_of_age() {
    let s = setup();
    open(s, one(id_gate_with(s, adults(), check_age())));
    give_age_id(s, s.voter);
    register(s, s.voter, SLOT_1);
    assert_eq(registered(s), 1);
}

// The round's entry point must check every rule: with a plain `check` nobody could tell the age rule was skipped.
#[test(should_fail_with = "wrong entry point for the age rule")]
unconstrained fn the_id_gate_rejects_an_entry_point_that_skips_a_rule() {
    let s = setup();
    open(s, one(id_gate_with(s, adults(), check())));
    give_id(s, s.voter, 0, adults());
    register(s, s.voter, SLOT_1);
}

#[test(should_fail_with = "rules are not the round's")]
unconstrained fn the_id_gate_rejects_other_rules_than_the_rounds() {
    let s = setup();
    open(s, one(id_gate_with(s, adults(), check())));
    let id = s.id;
    let voter = s.voter;
    let blob = bind_proof(voter, 0);
    let slot = capsule_slot(adults().hash());
    s.env.utility_context_at(id, |_| {
        capsules::store(id, PROOF_CAPSULE_SLOT, blob, voter);
        capsules::store(id, slot, no_rules(), voter);
    });
    register(s, s.voter, SLOT_1);
}

#[test(should_fail_with = "mock documents not allowed")]
unconstrained fn the_id_gate_rejects_mock_documents_unless_deployed_for_them() {
    let s = setup_with(false);
    open(s, one(id_gate_with(s, mock_documents(), check())));
    give_id(s, s.voter, 0, mock_documents());
    register(s, s.voter, SLOT_1);
}

#[test(should_fail)]
unconstrained fn the_id_gate_rejects_a_proof_made_for_another_account() {
    let s = setup();
    open(s, one(id_gate(s)));
    let id = s.id;
    let other = s.other;
    let blob = bind_proof(s.voter, 0);
    let slot = capsule_slot(no_rules().hash());
    s.env.utility_context_at(id, |_| {
        capsules::store(id, PROOF_CAPSULE_SLOT, blob, other);
        capsules::store(id, slot, no_rules(), other);
    });
    register(s, s.other, SLOT_1);
}

// ---------------------------------------------------------------------------------------------------------------------
// The example gate
// ---------------------------------------------------------------------------------------------------------------------

#[test]
unconstrained fn the_example_gate_works_beside_the_list_gate() {
    let s = setup();
    open(s, two(example_gate(s, s.voter), list_gate(s)));
    give_wallet(s, s.voter, WALLET_1, SLOT_1);
    register(s, s.voter, SLOT_1);
    assert_eq(registered(s), 1);
}

#[test(should_fail_with = "account not invited")]
unconstrained fn the_example_gate_rejects_another_account() {
    let s = setup();
    open(s, one(example_gate(s, s.voter)));
    register(s, s.other, SLOT_1);
}

#[test(should_fail)]
unconstrained fn the_example_gate_lets_an_account_in_once() {
    let s = setup();
    open(s, one(example_gate(s, s.voter)));
    register(s, s.voter, SLOT_1);
    register(s, s.voter, SLOT_2);
}
