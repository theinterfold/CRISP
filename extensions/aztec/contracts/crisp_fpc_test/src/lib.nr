// TXE tests of `CrispFpc`. The tickets are signed offline for the fee payer's address, which TXE derives from the contract's
// bytecode: after any change to `crisp_fpc`, run `pnpm fpc-test-vectors` in `extensions/aztec/sdk` and commit `vectors.nr`.

// TXE cannot run the last step of `sponsor`: it runs every call as a revertible one (the account's `end_setup` is
// bypassed), so electing the fee payer fails with "fee payer must be elected". A test of a valid ticket therefore expects exactly that
// failure: every check before it (the policy, the gas caps, the signature, the ticket nullifier) has passed. The
// complete flow, including a ticket's single use, runs against a real network (`extensions/aztec/e2e`).

mod vectors;

use crate::vectors::{
    ACTIVE, EXPIRES, SIG_A1, SIG_A2, SIG_A5, SIG_A_USER2, SIG_B4, SIGNER_A_X, SIGNER_A_Y, SIGNER_B_X, SIGNER_B_Y,
    SMALL_DA, SMALL_L2, TICKET_1, TICKET_2, TICKET_3, TICKET_4, TICKET_5, TICKET_MAX_DA, TICKET_MAX_L2, TXE_FPC,
    TXE_USER, TXE_USER2,
};
use aztec::{
    protocol::{
        abis::{gas::Gas, gas_fees::GasFees, gas_settings::GasSettings},
        address::AztecAddress,
        traits::ToField,
    },
    test::helpers::test_environment::{CallPrivateOptions, TestEnvironment},
};
use crisp_fpc::{CrispFpc, types::Policy};

global MAX_L2_GAS: u32 = 1_000_000;
global MAX_DA_GAS: u32 = 100_000;
global MAX_FEE: u128 = 1_000;

struct Setup {
    env: TestEnvironment,
    fpc: AztecAddress,
    admin: AztecAddress,
    user: AztecAddress,
    user2: AztecAddress,
}

fn policy(signer_x: [Field; 2], signer_y: [Field; 2]) -> Policy {
    Policy {
        signer_x,
        signer_y,
        max_l2_gas: MAX_L2_GAS,
        max_da_gas: MAX_DA_GAS,
        max_fee_per_l2_gas: MAX_FEE,
        max_fee_per_da_gas: MAX_FEE,
        max_priority_fee_per_l2_gas: 0,
        max_priority_fee_per_da_gas: 0,
    }
}

/// The fee payer with signer A's policy scheduled, as it is right after deployment: not yet in effect.
unconstrained fn deploy_inactive() -> Setup {
    let mut env = TestEnvironment::new();
    let admin = env.create_light_account();
    let user = env.create_light_account();
    let user2 = env.create_light_account();
    let fpc = env.deploy("@crisp_fpc/CrispFpc").with_public_initializer(
        admin,
        CrispFpc::interface().constructor(admin, policy(SIGNER_A_X, SIGNER_A_Y)),
    );
    Setup { env, fpc, admin, user, user2 }
}

/// The same, once the policy delay has passed. Fails when `vectors.nr` is stale.
unconstrained fn deploy() -> Setup {
    let setup = deploy_inactive();
    assert_eq(setup.fpc.to_field(), TXE_FPC, "stale vectors: run `pnpm fpc-test-vectors`");
    assert_eq(setup.user.to_field(), TXE_USER, "stale vectors: run `pnpm fpc-test-vectors`");
    assert_eq(setup.user2.to_field(), TXE_USER2, "stale vectors: run `pnpm fpc-test-vectors`");
    setup.env.mine_block_at(ACTIVE);
    setup
}

/// Prints what `pnpm fpc-test-vectors` signs for.
#[test]
unconstrained fn probe_addresses() {
    let setup = deploy_inactive();
    let (chain, version) = setup.env.private_context(|ctx| (ctx.chain_id(), ctx.version()));
    let fpc = setup.fpc;
    let user = setup.user;
    let user2 = setup.user2;
    std::println(f"fpc={fpc}");
    std::println(f"user={user}");
    std::println(f"user2={user2}");
    std::println(f"chain={chain}");
    std::println(f"version={version}");
}

/// The call of a voter's account, with gas settings inside the policy.
unconstrained fn sponsor(setup: Setup, from: AztecAddress, ticket_id: Field, expires_at: u64, signature: [u8; 64]) {
    sponsor_limited(setup, from, ticket_id, expires_at, TICKET_MAX_L2, TICKET_MAX_DA, signature);
}

unconstrained fn sponsor_limited(
    setup: Setup,
    from: AztecAddress,
    ticket_id: Field,
    expires_at: u64,
    max_l2_gas: u32,
    max_da_gas: u32,
    signature: [u8; 64],
) {
    setup.env.call_private_opts(
        from,
        CallPrivateOptions::new().with_gas_settings(limits(1_000, 1_000)),
        CrispFpc::at(setup.fpc).sponsor(ticket_id, expires_at, max_l2_gas, max_da_gas, signature),
    );
}

fn gas(gas_limits: Gas, teardown: Gas, max_fees: GasFees, priority: GasFees) -> GasSettings {
    GasSettings::new(gas_limits, teardown, max_fees, priority)
}

unconstrained fn sponsor_with_gas(setup: Setup, settings: GasSettings) {
    setup.env.call_private_opts(
        setup.user,
        CallPrivateOptions::new().with_gas_settings(settings),
        CrispFpc::at(setup.fpc).sponsor(TICKET_1, EXPIRES, TICKET_MAX_L2, TICKET_MAX_DA, SIG_A1),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------------------------------------------------

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn a_valid_ticket_reaches_the_election() {
    let setup = deploy();
    sponsor(setup, setup.user, TICKET_1, EXPIRES, SIG_A1);
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn a_second_ticket_is_as_valid() {
    let setup = deploy();
    sponsor(setup, setup.user, TICKET_2, EXPIRES, SIG_A2);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_ticket_is_for_its_account() {
    let setup = deploy();
    // User2's ticket, presented by the user.
    sponsor(setup, setup.user, TICKET_3, EXPIRES, SIG_A_USER2);
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn a_ticket_is_valid_for_its_account() {
    let setup = deploy();
    sponsor(setup, setup.user2, TICKET_3, EXPIRES, SIG_A_USER2);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_ticket_id_cannot_be_changed() {
    let setup = deploy();
    sponsor(setup, setup.user, TICKET_2, EXPIRES, SIG_A1);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn an_expiry_cannot_be_extended() {
    let setup = deploy();
    sponsor(setup, setup.user, TICKET_1, EXPIRES + 1, SIG_A1);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_ticket_of_another_signer_is_refused() {
    let setup = deploy();
    sponsor(setup, setup.user, TICKET_4, EXPIRES, SIG_B4);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_ticket_limit_cannot_be_raised() {
    let setup = deploy();
    // The small ticket's signature, presented with the larger limits.
    sponsor_limited(setup, setup.user, TICKET_5, EXPIRES, TICKET_MAX_L2, TICKET_MAX_DA, SIG_A5);
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn a_ticket_limited_below_the_policy_reaches_the_election() {
    let setup = deploy();
    setup.env.call_private_opts(
        setup.user,
        CallPrivateOptions::new().with_gas_settings(limits(SMALL_L2, SMALL_DA)),
        CrispFpc::at(setup.fpc).sponsor(TICKET_5, EXPIRES, SMALL_L2, SMALL_DA, SIG_A5),
    );
}

#[test(should_fail_with = "l2 gas limit above the ticket")]
unconstrained fn l2_gas_above_the_ticket_is_refused() {
    let setup = deploy();
    setup.env.call_private_opts(
        setup.user,
        CallPrivateOptions::new().with_gas_settings(limits(SMALL_L2 + 1, 0)),
        CrispFpc::at(setup.fpc).sponsor(TICKET_5, EXPIRES, SMALL_L2, SMALL_DA, SIG_A5),
    );
}

#[test(should_fail_with = "da gas limit above the ticket")]
unconstrained fn da_gas_above_the_ticket_is_refused() {
    let setup = deploy();
    setup.env.call_private_opts(
        setup.user,
        CallPrivateOptions::new().with_gas_settings(limits(0, SMALL_DA + 1)),
        CrispFpc::at(setup.fpc).sponsor(TICKET_5, EXPIRES, SMALL_L2, SMALL_DA, SIG_A5),
    );
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_malformed_signature_is_refused() {
    let setup = deploy();
    let mut signature = SIG_A1;
    signature[10] = signature[10] ^ 1;
    sponsor(setup, setup.user, TICKET_1, EXPIRES, signature);
}

#[test(should_fail_with = "gas limit above the policy")]
unconstrained fn nothing_is_sponsored_before_the_policy_takes_effect() {
    let setup = deploy_inactive();
    sponsor(setup, setup.user, TICKET_1, EXPIRES, SIG_A1);
}

// ---------------------------------------------------------------------------------------------------------------------
// Gas settings
// ---------------------------------------------------------------------------------------------------------------------

unconstrained fn limits(l2: u32, da: u32) -> GasSettings {
    gas(Gas::new(da, l2), Gas::new(0, 0), GasFees::new(0, 0), GasFees::new(0, 0))
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn gas_at_the_caps_reaches_the_election() {
    let setup = deploy();
    sponsor_with_gas(
        setup,
        gas(
            Gas::new(MAX_DA_GAS, MAX_L2_GAS),
            Gas::new(0, 0),
            GasFees::new(MAX_FEE, MAX_FEE),
            GasFees::new(0, 0),
        ),
    );
}

#[test(should_fail_with = "l2 gas limit above the policy")]
unconstrained fn l2_gas_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, limits(MAX_L2_GAS + 1, 0));
}

#[test(should_fail_with = "da gas limit above the policy")]
unconstrained fn da_gas_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, limits(0, MAX_DA_GAS + 1));
}

#[test(should_fail_with = "teardown gas limits must be zero")]
unconstrained fn an_l2_teardown_gas_limit_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(0, 1), GasFees::new(0, 0), GasFees::new(0, 0)));
}

#[test(should_fail_with = "teardown gas limits must be zero")]
unconstrained fn a_da_teardown_gas_limit_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(1, 0), GasFees::new(0, 0), GasFees::new(0, 0)));
}

#[test(should_fail_with = "l2 gas fee above the policy")]
unconstrained fn an_l2_fee_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(0, 0), GasFees::new(0, MAX_FEE + 1), GasFees::new(0, 0)));
}

#[test(should_fail_with = "da gas fee above the policy")]
unconstrained fn a_da_fee_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(0, 0), GasFees::new(MAX_FEE + 1, 0), GasFees::new(0, 0)));
}

#[test(should_fail_with = "l2 priority fee above the policy")]
unconstrained fn an_l2_priority_fee_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(0, 0), GasFees::new(0, 0), GasFees::new(0, 1)));
}

#[test(should_fail_with = "da priority fee above the policy")]
unconstrained fn a_da_priority_fee_above_the_cap_is_refused() {
    let setup = deploy();
    sponsor_with_gas(setup, gas(Gas::new(0, 0), Gas::new(0, 0), GasFees::new(0, 0), GasFees::new(1, 0)));
}

// ---------------------------------------------------------------------------------------------------------------------
// Administration
// ---------------------------------------------------------------------------------------------------------------------

#[test]
unconstrained fn the_deployer_named_admin_administers() {
    let setup = deploy();
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_admin()), setup.admin);
    let current = setup.env.execute_utility(CrispFpc::at(setup.fpc).get_policy());
    assert_eq(current, policy(SIGNER_A_X, SIGNER_A_Y));
}

#[test(should_fail_with = "caller is not the admin")]
unconstrained fn only_the_admin_sets_the_policy() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
}

#[test(should_fail_with = "caller is not the admin")]
unconstrained fn only_the_admin_proposes_an_admin() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).propose_admin(setup.user));
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn the_old_signer_rules_until_the_delay_passes() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
    setup.env.mine_block_at(ACTIVE + 60);
    sponsor(setup, setup.user, TICKET_1, EXPIRES, SIG_A1);
}

#[test(should_fail_with = "fee payer must be elected")]
unconstrained fn the_new_signer_rules_after_the_delay() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
    setup.env.mine_block_at(ACTIVE + 3600 + 60);
    sponsor(setup, setup.user, TICKET_4, EXPIRES, SIG_B4);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn the_replaced_signer_is_refused() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
    setup.env.mine_block_at(ACTIVE + 3600 + 60);
    sponsor(setup, setup.user, TICKET_1, EXPIRES, SIG_A1);
}

#[test(should_fail_with = "invalid ticket")]
unconstrained fn a_new_signer_is_not_accepted_before_the_delay() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
    setup.env.mine_block_at(ACTIVE + 60);
    sponsor(setup, setup.user, TICKET_4, EXPIRES, SIG_B4);
}

#[test]
unconstrained fn a_proposal_changes_nothing_until_accepted() {
    let setup = deploy();
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_pending_admin()), AztecAddress::zero());
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_pending_admin()), setup.user);
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_admin()), setup.admin);
    // The proposer still administers.
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
}

#[test]
unconstrained fn the_proposed_admin_accepts() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).accept_admin());
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_admin()), setup.user);
    assert_eq(setup.env.execute_utility(CrispFpc::at(setup.fpc).get_pending_admin()), AztecAddress::zero());
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
}

#[test(should_fail_with = "caller is not the proposed admin")]
unconstrained fn another_account_cannot_accept() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    let _ = setup.env.call_public(setup.user2, CrispFpc::at(setup.fpc).accept_admin());
}

#[test(should_fail_with = "caller is not the proposed admin")]
unconstrained fn the_proposer_cannot_accept_for_the_proposed() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).accept_admin());
}

#[test(should_fail_with = "no admin is proposed")]
unconstrained fn nothing_to_accept_without_a_proposal() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).accept_admin());
}

#[test(should_fail_with = "the new admin cannot be the zero address")]
unconstrained fn the_zero_address_is_refused() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(AztecAddress::zero()));
}

#[test(should_fail_with = "caller is not the admin")]
unconstrained fn the_old_admin_loses_power() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).accept_admin());
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).set_policy(policy(SIGNER_B_X, SIGNER_B_Y)));
}

#[test(should_fail_with = "caller is not the proposed admin")]
unconstrained fn a_new_proposal_replaces_the_old() {
    let setup = deploy();
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user));
    let _ = setup.env.call_public(setup.admin, CrispFpc::at(setup.fpc).propose_admin(setup.user2));
    let _ = setup.env.call_public(setup.user, CrispFpc::at(setup.fpc).accept_admin());
}
