pub mod identity;
pub mod messages;
mod tests;
pub mod types;

use aztec::macros::aztec;

/// CRISP on Aztec: voters register with a ZKPassport proof and cast ballots proven by the two base circuits; the
/// contract builds the census tree and the input tree, and sends the input root to L1 when the round closes.
#[aztec]
pub contract CrispAztec {
    use crate::{
        identity::{assert_registration_shape, service_config, with_nationality_rule},
        messages::round_content,
        types::{Config, RoundConfig},
    };
    use crisp_aztec_lib::{
        ballot::{crisp_public_inputs, ENCRYPTION_PUBLIC_INPUTS},
        constants::{
            LOG_INPUT_COMMITTED, LOG_KEY_PUBLISHED, LOG_MEMBER_REGISTERED, LOG_ROUND_CLOSED, LOG_ROUND_OPENED,
            MAX_LEAVES, MAX_VALIDITY_PERIOD, NATIONALITY_NONE, NATIONALITY_OUT,
        },
        hashing::{
            availability_digest, ballot_digest, from_halves, full_e3_id, input_id, input_leaf,
            key_content, root_content, to_halves,
        },
        nodes::PublicNodes,
        tree::{ceil_log2, lazy_insert, lazy_root, lean_insert},
        types::InputEntry,
    };
    use aztec::{
        macros::{functions::{external, initializer, only_self}, storage::storage},
        protocol::address::{AztecAddress, EthAddress},
        state_vars::{Map, PublicImmutable, PublicMutable},
    };
    use bb_proof_verification::{UltraHonkProof, UltraHonkVerificationKey, verify_honk_proof_non_zk};
    use poseidon::{poseidon::bn254::hash_2, poseidon2::Poseidon2};
    use zkpassport_aztec_verifier::{
        query::Query,
        verify::{emit_uniqueness_nullifier, verify_zkpassport_proof_with_registry},
    };

    #[storage]
    struct Storage<Context> {
        config: PublicImmutable<Config, Context>,
        // Round parameters and committee key, written once each from an L1 message.
        rounds: Map<Field, PublicImmutable<RoundConfig, Context>, Context>,
        committee_keys: Map<Field, PublicImmutable<Field, Context>, Context>,
        closed: Map<Field, PublicMutable<bool, Context>, Context>,
        // Census tree (LeanIMT): leaf count, frontier by level (the root is the node at the tree's depth), every
        // root a member proof may have been made against, and the slots already registered.
        census_count: Map<Field, PublicMutable<u32, Context>, Context>,
        census_nodes: Map<Field, Map<u32, PublicMutable<Field, Context>, Context>, Context>,
        census_roots: Map<Field, Map<Field, PublicMutable<bool, Context>, Context>, Context>,
        registered_slots: Map<Field, Map<Field, PublicMutable<bool, Context>, Context>, Context>,
        // Input tree (LazyIMT): leaf count, frontier by level, the (slot, commitment) of each input for the parent
        // rule, the latest input of each slot (index + 1, 0 for none; usable or not) and the leaves committed so far.
        // A sender states the latest input it saw, so a lost race reverts and retries with the same attestation; the
        // guard is the sender's own argument, though, so a leaf may be committed once (`committed_leaves`): a leaf binds
        // the bytes hash, commitment, slot and parent that the attestation covers. Do not reorder: the fee server reads
        // `input_count` and the census count at fixed storage slots, and `committed_leaves` stays last.
        input_count: Map<Field, PublicMutable<u32, Context>, Context>,
        input_frontier: Map<Field, Map<u32, PublicMutable<Field, Context>, Context>, Context>,
        inputs: Map<Field, Map<u32, PublicMutable<InputEntry, Context>, Context>, Context>,
        slot_heads: Map<Field, Map<Field, PublicMutable<u32, Context>, Context>, Context>,
        committed_leaves: Map<Field, Map<Field, PublicMutable<bool, Context>, Context>, Context>,
    }

    #[external("public")]
    #[initializer]
    fn constructor(
        l1_program: EthAddress,
        interfold: EthAddress,
        ballot_domain_separator: [u8; 32],
        availability_domain_separator: [u8; 32],
        availability_signer_pubkey_x: [u8; 32],
        availability_signer_pubkey_y: [u8; 32],
        encryption_vk_hash: Field,
        crisp_vk_hash: Field,
        zkpassport_domain_hash: Field,
        zkpassport_circuit_version: Field,
        zkpassport_validity_period: u64,
        zkpassport_registry: AztecAddress,
        allow_mock_documents: bool,
    ) {
        // A zero period accepts no proof; one near u64::MAX overflows the validity check. ZKPassport proofs are
        // timestamped by the day, so a week is far beyond any need.
        assert(
            (zkpassport_validity_period != 0) & (zkpassport_validity_period <= MAX_VALIDITY_PERIOD),
            "validity period out of range",
        );
        self.storage.config.initialize(Config {
            l1_program,
            interfold,
            ballot_domain: to_halves(ballot_domain_separator),
            availability_domain: to_halves(availability_domain_separator),
            signer_x: to_halves(availability_signer_pubkey_x),
            signer_y: to_halves(availability_signer_pubkey_y),
            encryption_vk_hash,
            crisp_vk_hash,
            zkpassport_domain: zkpassport_domain_hash,
            zkpassport_version: zkpassport_circuit_version,
            zkpassport_validity_period,
            zkpassport_registry,
            allow_mock_documents,
        });
    }

    // ---------------------------------------------------------------------------------------------------------
    // L1 -> L2 messages
    // ---------------------------------------------------------------------------------------------------------

    /// Opens a round from the ROUND message of `Interfold.request`. Anyone may call it; the message authenticates the
    /// arguments, and consuming it makes a round open once.
    #[external("public")]
    fn open_round(
        round_id: Field,
        num_options: Field,
        credits: Field,
        input_start: u64,
        input_end: u64,
        census_limit: u32,
        scope_hash: Field,
        min_age: u8,
        allow_mock_documents: bool,
        nationality_mode: u8,
        nationality_commitment: Field,
        leaf_index: Field,
    ) {
        round_id.assert_max_bit_size::<96>();
        assert((census_limit != 0) & (census_limit <= MAX_LEAVES), "census limit out of range");
        assert(input_start < input_end, "empty input window");
        assert(nationality_mode <= NATIONALITY_OUT, "invalid nationality mode");
        if nationality_mode == NATIONALITY_NONE {
            assert(nationality_commitment == 0, "unexpected nationality commitment");
        } else {
            assert(nationality_commitment != 0, "missing nationality commitment");
        }

        let config = self.storage.config.read();
        // Mock documents are free to mint: only a deployment that opted in (testnets) opens rounds that accept them.
        assert(!allow_mock_documents | config.allow_mock_documents, "mock documents not allowed");
        let content = round_content(
            round_id,
            num_options,
            credits,
            input_start,
            input_end,
            census_limit,
            scope_hash,
            min_age,
            allow_mock_documents,
            nationality_mode,
            nationality_commitment,
        );
        self.context.consume_l1_to_l2_message(content, [0], config.l1_program, leaf_index);

        self.storage.rounds.at(round_id).initialize(RoundConfig {
            num_options,
            credits,
            input_start,
            input_end,
            census_limit,
            scope_hash,
            min_age,
            allow_mock_documents,
            nationality_mode,
            nationality_commitment,
        });
        self.context.emit_public_log_unsafe(LOG_ROUND_OPENED, [round_id]);
    }

    /// Stores the committee public key from the KEY message of `publishCommitteeKey`. Anyone may call it.
    #[external("public")]
    fn publish_key(round_id: Field, committee_public_key: Field, leaf_index: Field) {
        let config = self.storage.config.read();
        self.context.consume_l1_to_l2_message(
            key_content(round_id, committee_public_key),
            [0],
            config.l1_program,
            leaf_index,
        );

        self.storage.committee_keys.at(round_id).initialize(committee_public_key);
        self.context.emit_public_log_unsafe(LOG_KEY_PUBLISHED, [round_id, committee_public_key]);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Registration
    // ---------------------------------------------------------------------------------------------------------

    /// Registers `slot` for a round with no age and no nationality rule. The caller proves, with a ZKPassport
    /// proof bound to its own address and delivered in the proof capsule, that it holds a document nobody registered in
    /// this round. The four `register*` entry points differ only in the query they verify: a query's size is a
    /// compile-time constant, so each rule shape needs its own.
    #[external("private")]
    fn register(round_id: Field, slot: Field) {
        slot.assert_max_bit_size::<160>();
        let config = self.storage.config.read();
        let round = self.storage.rounds.at(round_id).read();
        assert_registration_shape(round, false, false);

        let user = self.msg_sender();
        let query = Query::new().bind_user_address(user);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            config.zkpassport_registry,
            user,
            service_config(config, round),
            query,
        );
        emit_uniqueness_nullifier(self.context, verified.unique_identifier);

        let census_leaf = hash_2([slot, round.credits]);
        self.enqueue_self._add_member(round_id, slot, census_leaf);
    }

    /// Registers `slot` for a round with a minimum age: the proof must also show the holder is at least
    /// that old.
    #[external("private")]
    fn register_with_age(round_id: Field, slot: Field) {
        slot.assert_max_bit_size::<160>();
        let config = self.storage.config.read();
        let round = self.storage.rounds.at(round_id).read();
        assert_registration_shape(round, true, false);

        let user = self.msg_sender();
        let query = Query::new().age_min(round.min_age).bind_user_address(user);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            config.zkpassport_registry,
            user,
            service_config(config, round),
            query,
        );
        emit_uniqueness_nullifier(self.context, verified.unique_identifier);

        let census_leaf = hash_2([slot, round.credits]);
        self.enqueue_self._add_member(round_id, slot, census_leaf);
    }

    /// Registers `slot` for a round with a nationality rule: the proof must show the holder's nationality is
    /// in (or, for mode 2, not in) the list whose ZKPassport parameter commitment the round carries.
    #[external("private")]
    fn register_with_nationality(round_id: Field, slot: Field) {
        slot.assert_max_bit_size::<160>();
        let config = self.storage.config.read();
        let round = self.storage.rounds.at(round_id).read();
        assert_registration_shape(round, false, true);

        let user = self.msg_sender();
        let query = with_nationality_rule(Query::new(), round).bind_user_address(user);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            config.zkpassport_registry,
            user,
            service_config(config, round),
            query,
        );
        emit_uniqueness_nullifier(self.context, verified.unique_identifier);

        let census_leaf = hash_2([slot, round.credits]);
        self.enqueue_self._add_member(round_id, slot, census_leaf);
    }

    /// Registers `slot` for a round with both a minimum age and a nationality rule.
    #[external("private")]
    fn register_with_age_and_nationality(round_id: Field, slot: Field) {
        slot.assert_max_bit_size::<160>();
        let config = self.storage.config.read();
        let round = self.storage.rounds.at(round_id).read();
        assert_registration_shape(round, true, true);

        let user = self.msg_sender();
        let query = with_nationality_rule(Query::new().age_min(round.min_age), round).bind_user_address(user);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            config.zkpassport_registry,
            user,
            service_config(config, round),
            query,
        );
        emit_uniqueness_nullifier(self.context, verified.unique_identifier);

        let census_leaf = hash_2([slot, round.credits]);
        self.enqueue_self._add_member(round_id, slot, census_leaf);
    }

    /// The census insert every registration ends in: window, slot uniqueness, capacity, LeanIMT insert, root history,
    /// `MEMBER_REGISTERED` log.
    #[external("public")]
    #[only_self]
    fn _add_member(round_id: Field, slot: Field, census_leaf: Field) {
        let round = self.storage.rounds.at(round_id).read();
        assert(self.context.timestamp() < round.input_end, "registration closed");

        let registered = self.storage.registered_slots.at(round_id).at(slot);
        assert(!registered.read(), "slot already registered");
        registered.write(true);

        let index = self.storage.census_count.at(round_id).read();
        assert(index < round.census_limit, "census full");
        let mut nodes = PublicNodes { nodes: self.storage.census_nodes.at(round_id) };
        let root = lean_insert(&mut nodes, index, census_leaf);
        self.storage.census_count.at(round_id).write(index + 1);
        self.storage.census_roots.at(round_id).at(root).write(true);

        self.context.emit_public_log_unsafe(
            LOG_MEMBER_REGISTERED,
            [round_id, index as Field, slot, census_leaf, root],
        );
    }

    // ---------------------------------------------------------------------------------------------------------
    // Ballots
    // ---------------------------------------------------------------------------------------------------------

    /// Commits one ballot: the two base proofs of the ballot for `slot` (`user_data_encryption` and crisp,
    /// non-ZK UltraHonk proofs, which this private function keeps from the
    /// network), the availability service's attestation of the ciphertext, and the bytes the input tree leaf commits to.
    /// Votes and masks enter the same way.
    ///
    /// L1 verifies one fold of the two proofs; here the fold circuit is replaced by checking the
    /// proofs one by one and linking their public inputs (`ballot.nr` lists every check).
    #[external("private")]
    fn cast(
        round_id: Field,
        encryption_vk: UltraHonkVerificationKey,
        encryption_proof: UltraHonkProof,
        encryption_public_inputs: [Field; ENCRYPTION_PUBLIC_INPUTS],
        crisp_vk: UltraHonkVerificationKey,
        crisp_proof: UltraHonkProof,
        slot: Field,
        ct_commitment: Field,
        encrypted_vote_hash: [u8; 32],
        parent_index_plus_one: u32,
        last_seen_plus_one: u32,
        prev_commitment: Field,
        census_root: Field,
        expires_at: u64,
        signature: [u8; 64],
    ) {
        let config = self.storage.config.read();
        let round = self.storage.rounds.at(round_id).read();
        let committee_key = self.storage.committee_keys.at(round_id).read();
        assert(encrypted_vote_hash != [0; 32], "empty encrypted vote hash");

        // Everything signed or proved off-chain names the round by its full Interfold e3Id.
        let e3_id = full_e3_id(config.interfold, round_id);

        // The crisp proof's public inputs, in the order the circuit declares them.
        let digest = to_halves(ballot_digest(from_halves(config.ballot_domain), e3_id, slot, ct_commitment));
        let crisp_pi = crisp_public_inputs(
            encryption_public_inputs,
            committee_key,
            [
                prev_commitment,
                digest[0],
                digest[1],
                slot,
                census_root,
                (parent_index_plus_one == 0) as Field,
                round.num_options,
                ct_commitment,
            ],
        );

        let encryption_vk_hash = Poseidon2::hash(encryption_vk, encryption_vk.len());
        assert_eq(encryption_vk_hash, config.encryption_vk_hash, "unexpected encryption verification key");
        let crisp_vk_hash = Poseidon2::hash(crisp_vk, crisp_vk.len());
        assert_eq(crisp_vk_hash, config.crisp_vk_hash, "unexpected crisp verification key");
        verify_honk_proof_non_zk(encryption_vk, encryption_proof, encryption_public_inputs, encryption_vk_hash);
        verify_honk_proof_non_zk(crisp_vk, crisp_proof, crisp_pi, crisp_vk_hash);

        // The availability service attests that it holds the ciphertext behind this input.
        let id = input_id(
            config.l1_program,
            e3_id,
            encrypted_vote_hash,
            ct_commitment,
            slot,
            parent_index_plus_one,
        );
        let attestation = availability_digest(from_halves(config.availability_domain), e3_id, id, expires_at);
        assert(
            std::ecdsa_secp256k1::verify_signature(
                from_halves(config.signer_x),
                from_halves(config.signer_y),
                signature,
                attestation,
            ),
            "invalid availability attestation",
        );

        let vote_hash = to_halves(encrypted_vote_hash);
        self.enqueue_self._append_input(
            round_id,
            slot,
            ct_commitment,
            prev_commitment,
            census_root,
            parent_index_plus_one,
            last_seen_plus_one,
            input_leaf(encrypted_vote_hash, ct_commitment, slot, parent_index_plus_one),
            expires_at,
            vote_hash[0],
            vote_hash[1],
        );
    }

    #[external("public")]
    #[only_self]
    fn _append_input(
        round_id: Field,
        slot: Field,
        ct_commitment: Field,
        prev_commitment: Field,
        census_root: Field,
        parent_index_plus_one: u32,
        last_seen_plus_one: u32,
        leaf: Field,
        expires_at: u64,
        vote_hash_hi: Field,
        vote_hash_lo: Field,
    ) {
        let round = self.storage.rounds.at(round_id).read();
        let now = self.context.timestamp();
        assert((round.input_start <= now) & (now < round.input_end), "outside the input window");
        assert(now < expires_at, "availability attestation expired");
        assert(self.storage.census_roots.at(round_id).at(census_root).read(), "unknown census root");

        let index = self.storage.input_count.at(round_id).read();
        assert(index < MAX_LEAVES, "input tree full");

        // The sender names two things. `last_seen_plus_one` is the slot's latest committed input as the sender saw it
        // (index + 1, 0 for an empty slot): a lost race, or a replay with unchanged arguments, finds the slot moved on and
        // reverts, so it can be retried against the new state instead of being committed and then dropped by the tally.
        // `parent_index_plus_one` is the entry the input extends, and it need not be the latest: the tally takes an
        // input only if its parent is the end of the slot's chain of *usable* entries (`program/src/lib.rs`,
        // `chain_head_per_slot`), and this contract cannot tell a usable entry from one whose bytes do not re-commit.
        // So the sender, who can read the bytes, picks the parent the tally will count: the last usable entry, or none
        // when the slot holds nothing usable (also allowed on an occupied slot, as in the L1 `CRISPProgram`). What this
        // contract checks is that the parent exists, belongs to this slot, and that `prev_commitment` is its commitment,
        // which the crisp proof opens.
        let head = self.storage.slot_heads.at(round_id).at(slot);
        assert(last_seen_plus_one == head.read(), "last seen input is not the slot head");
        // One attestation commits one leaf: re-sending the same input with a fresh guard would otherwise add copies the
        // tally drops but the tree, the compute guest and the cover must carry, and each copy moves the guard under the
        // slot's owner. L1 and `CrispAztecVotes` refuse a repeated input the same way.
        let committed = self.storage.committed_leaves.at(round_id).at(leaf);
        assert(!committed.read(), "input already committed");
        committed.write(true);
        if parent_index_plus_one == 0 {
            assert(prev_commitment == 0, "first ballot names a parent commitment");
        } else {
            assert(parent_index_plus_one <= index, "parent does not exist");
            let parent = self.storage.inputs.at(round_id).at(parent_index_plus_one - 1).read();
            assert(
                (prev_commitment != 0) & (parent.slot == slot) & (parent.commitment == prev_commitment),
                "parent does not match",
            );
        }

        self.storage.inputs.at(round_id).at(index).write(InputEntry { slot, commitment: ct_commitment });
        head.write(index + 1);
        let mut nodes = PublicNodes { nodes: self.storage.input_frontier.at(round_id) };
        lazy_insert(&mut nodes, index, leaf);
        self.storage.input_count.at(round_id).write(index + 1);

        self.context.emit_public_log_unsafe(
            LOG_INPUT_COMMITTED,
            [
                round_id,
                index as Field,
                slot,
                ct_commitment,
                vote_hash_hi,
                vote_hash_lo,
                parent_index_plus_one as Field,
            ],
        );
    }

    // ---------------------------------------------------------------------------------------------------------
    // Closing
    // ---------------------------------------------------------------------------------------------------------

    /// Seals the round after its input window, sends `(roundId, inputRoot, numInputs)` to L1 and returns the input root.
    /// Anyone may call it, once.
    #[external("public")]
    fn close_round(round_id: Field) -> Field {
        let round = self.storage.rounds.at(round_id).read();
        assert(self.context.timestamp() >= round.input_end, "input window still open");

        let closed = self.storage.closed.at(round_id);
        assert(!closed.read(), "round already closed");
        closed.write(true);

        let count = self.storage.input_count.at(round_id).read();
        let mut nodes = PublicNodes { nodes: self.storage.input_frontier.at(round_id) };
        let root = lazy_root(&mut nodes, count);

        let config = self.storage.config.read();
        self.context.message_portal(config.l1_program, root_content(round_id, root, count));
        self.context.emit_public_log_unsafe(LOG_ROUND_CLOSED, [round_id, root, count as Field]);
        root
    }

    // ---------------------------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------------------------

    #[external("utility")]
    unconstrained fn get_config() -> Config {
        self.storage.config.read()
    }

    #[external("utility")]
    unconstrained fn get_round(round_id: Field) -> RoundConfig {
        self.storage.rounds.at(round_id).read()
    }

    #[external("utility")]
    unconstrained fn get_committee_key(round_id: Field) -> Field {
        self.storage.committee_keys.at(round_id).read()
    }

    #[external("utility")]
    unconstrained fn is_closed(round_id: Field) -> bool {
        self.storage.closed.at(round_id).read()
    }

    #[external("utility")]
    unconstrained fn get_input_count(round_id: Field) -> u32 {
        self.storage.input_count.at(round_id).read()
    }

    #[external("utility")]
    unconstrained fn get_census_count(round_id: Field) -> u32 {
        self.storage.census_count.at(round_id).read()
    }

    /// The census root now; 0 before the first registration.
    #[external("utility")]
    unconstrained fn get_census_root(round_id: Field) -> Field {
        let count = self.storage.census_count.at(round_id).read();
        if count == 0 {
            0
        } else {
            self.storage.census_nodes.at(round_id).at(ceil_log2(count)).read()
        }
    }

    #[external("utility")]
    unconstrained fn is_census_root_known(round_id: Field, root: Field) -> bool {
        self.storage.census_roots.at(round_id).at(root).read()
    }

    #[external("utility")]
    unconstrained fn is_slot_registered(round_id: Field, slot: Field) -> bool {
        self.storage.registered_slots.at(round_id).at(slot).read()
    }

    #[external("utility")]
    unconstrained fn get_input(round_id: Field, index: u32) -> InputEntry {
        self.storage.inputs.at(round_id).at(index).read()
    }
}
