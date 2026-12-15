pub mod ticket;
pub mod types;

use aztec::macros::aztec;

/// The fee payer of CRISP voters on Aztec networks that have no SponsoredFPC (mainnet). It pays a transaction's fee in
/// Fee Juice, from its own balance, when the transaction's account presents a **ticket**: a single-use voucher signed
/// by the CRISP operator's secp256k1 key for that account and that network.
///
/// Why tickets, and why not a restriction to `CrispAztec` calls: a fee payer runs in the setup phase as one call of the
/// account's entrypoint and cannot see the other calls of the transaction, nor can it enqueue a public check (the
/// nodes' setup allow-list admits no contract of ours). So the only things it can enforce are what it is given: the
/// account, the gas settings, the time, and an operator signature. The operator signs only for accounts it serves, so
/// the budget and the abuse policy (per account, per round, per address) live off-chain where they can change, and the
/// contract bounds what one ticket can cost (`Policy`) and lets the operator be replaced (`set_policy`).
///
/// Fee Juice cannot be withdrawn from a contract: fund it in steps.
#[aztec]
pub contract CrispFpc {
    use crate::{
        ticket::{assert_within_policy, assert_within_ticket, ticket_digest, ticket_nullifier},
        types::Policy,
    };
    use aztec::{
        macros::{functions::{allow_phase_change, external, initializer}, storage::storage},
        protocol::address::AztecAddress,
        state_vars::{DelayedPublicMutable, PublicMutable},
    };
    use crisp_aztec_lib::hashing::from_halves;

    /// How long a new policy (signer, caps) waits before it takes effect: the shortest delay Aztec accepts. Private
    /// reads of the policy cap a transaction's lifetime at this, which only matters if a ticket outlives it.
    pub global POLICY_DELAY: u64 = 60 * 60;

    #[storage]
    struct Storage<Context> {
        admin: PublicMutable<AztecAddress, Context>,
        /// Proposed by the admin, not an admin until it accepts (`accept_admin`); zero when none is proposed.
        pending_admin: PublicMutable<AztecAddress, Context>,
        policy: DelayedPublicMutable<Policy, POLICY_DELAY, Context>,
    }

    /// `policy` takes effect after `POLICY_DELAY`; until then nothing is sponsored.
    #[external("public")]
    #[initializer]
    fn constructor(admin: AztecAddress, policy: Policy) {
        self.storage.admin.write(admin);
        self.storage.policy.schedule_value_change(policy);
    }

    /// Pays this transaction's fee. Call it as the transaction's fee payment: from the account's entrypoint, in the setup
    /// phase.
    ///
    /// `signature` is the operator's secp256k1 signature of `ticket_digest(this, chain id, rollup version, caller,
    /// ticket_id, expires_at, max_l2_gas, max_da_gas)` (the 64-byte `r ‖ s`, low `s`). The ticket is spent by a
    /// nullifier, so it works once, and the transaction must be included by `expires_at`. The gas limits must stay
    /// within the ticket's (sized by the issuer to the action) and within the policy's caps, the hard ceiling; teardown
    /// limits must be zero.
    #[external("private")]
    #[allow_phase_change] // it ends the setup phase itself
    fn sponsor(ticket_id: Field, expires_at: u64, max_l2_gas: u32, max_da_gas: u32, signature: [u8; 64]) {
        let account = self.msg_sender();
        let policy = self.storage.policy.get_current_value();

        assert_within_policy(self.context.gas_settings(), policy);
        assert_within_ticket(self.context.gas_settings(), max_l2_gas, max_da_gas);

        let digest = ticket_digest(
            self.context.this_address(),
            self.context.chain_id(),
            self.context.version(),
            account,
            ticket_id,
            expires_at,
            max_l2_gas,
            max_da_gas,
        );
        assert(
            std::ecdsa_secp256k1::verify_signature(
                from_halves(policy.signer_x),
                from_halves(policy.signer_y),
                signature,
                digest,
            ),
            "invalid ticket",
        );

        // The transaction is dropped from the pool and never included after the ticket expires.
        self.context.set_expiration_timestamp(expires_at);
        self.context.push_nullifier_unsafe(ticket_nullifier(ticket_id));

        self.context.set_as_fee_payer();
        self.context.end_setup();
    }

    /// Replaces the policy after `POLICY_DELAY`; a change not yet in effect is replaced by the next one.
    #[external("public")]
    fn set_policy(policy: Policy) {
        assert_eq(self.storage.admin.read(), self.msg_sender(), "caller is not the admin");
        self.storage.policy.schedule_value_change(policy);
    }

    /// First step of a handover: names the next admin. Nothing changes until that account calls `accept_admin`, so a
    /// mistyped address cannot lock the contract; propose again to replace a proposal. The zero address is refused (it
    /// would only cancel; accepting is impossible for it).
    #[external("public")]
    fn propose_admin(new_admin: AztecAddress) {
        assert_eq(self.storage.admin.read(), self.msg_sender(), "caller is not the admin");
        assert(!new_admin.is_zero(), "the new admin cannot be the zero address");
        self.storage.pending_admin.write(new_admin);
    }

    /// Second step: the proposed account takes over.
    #[external("public")]
    fn accept_admin() {
        let pending = self.storage.pending_admin.read();
        assert(!pending.is_zero(), "no admin is proposed");
        assert_eq(pending, self.msg_sender(), "caller is not the proposed admin");
        self.storage.admin.write(pending);
        self.storage.pending_admin.write(AztecAddress::zero());
    }

    #[external("utility")]
    unconstrained fn get_admin() -> AztecAddress {
        self.storage.admin.read()
    }

    /// The proposed admin, zero when none.
    #[external("utility")]
    unconstrained fn get_pending_admin() -> AztecAddress {
        self.storage.pending_admin.read()
    }

    /// The policy in effect now.
    #[external("utility")]
    unconstrained fn get_policy() -> Policy {
        self.storage.policy.get_current_value()
    }
}
