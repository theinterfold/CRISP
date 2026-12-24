pub mod rules;
pub mod types;

use aztec::macros::aztec;

/// A gate for people: the voter proves with ZKPassport that it holds an identity document nobody registered in this round, and
/// that the document meets the round's age and nationality rules. `config` is the hash of the rules (`types::Rules`).
///
/// The proof is bound to the voter's Aztec account and delivered in the ZKPassport proof capsule. A document registers once per
/// round, whatever the rules, so a round names this gate once.
#[aztec]
pub contract CrispGateId {
    use crate::{rules::{assert_shape, load_rules, service_config, with_nationality_rule}, types::Service};
    use aztec::{
        macros::{functions::{external, initializer}, storage::storage},
        protocol::{address::AztecAddress, traits::ToField},
        state_vars::PublicImmutable,
    };
    use crisp_aztec_lib::constants::MAX_VALIDITY_PERIOD;
    use zkpassport_aztec_verifier::{
        query::Query,
        verify::{emit_custom_uniqueness_nullifier, verify_zkpassport_proof_with_registry},
    };

    #[storage]
    struct Storage<Context> {
        service: PublicImmutable<Service, Context>,
    }

    #[external("public")]
    #[initializer]
    fn constructor(
        domain_hash: Field,
        circuit_version: Field,
        validity_period: u64,
        registry: AztecAddress,
        allow_mock_documents: bool,
    ) {
        // A zero period accepts no proof; one near u64::MAX overflows the validity check.
        assert((validity_period != 0) & (validity_period <= MAX_VALIDITY_PERIOD), "validity period out of range");
        self.storage.service.initialize(
            Service { domain: domain_hash, version: circuit_version, validity_period, registry, allow_mock_documents },
        );
    }

    // The entry points differ only in the query they verify: a query's size is a compile-time constant, so each shape of rules
    // needs its own, and the round names the one it needs.

    #[external("private")]
    fn check(round_id: Field, scope_hash: Field, account: AztecAddress, _slot: Field, config: Field) {
        let rules = load_rules(self.context, account, config);
        assert_shape(rules, false, false);
        let service = self.storage.service.read();
        let query = Query::new().bind_user_address(account);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            service.registry,
            account,
            service_config(service, rules, scope_hash),
            query,
        );
        emit_custom_uniqueness_nullifier(
            self.context,
            verified.unique_identifier,
            [self.msg_sender().to_field(), round_id],
        );
    }

    #[external("private")]
    fn check_age(round_id: Field, scope_hash: Field, account: AztecAddress, _slot: Field, config: Field) {
        let rules = load_rules(self.context, account, config);
        assert_shape(rules, true, false);
        let service = self.storage.service.read();
        let query = Query::new().age_min(rules.min_age).bind_user_address(account);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            service.registry,
            account,
            service_config(service, rules, scope_hash),
            query,
        );
        emit_custom_uniqueness_nullifier(
            self.context,
            verified.unique_identifier,
            [self.msg_sender().to_field(), round_id],
        );
    }

    #[external("private")]
    fn check_nationality(round_id: Field, scope_hash: Field, account: AztecAddress, _slot: Field, config: Field) {
        let rules = load_rules(self.context, account, config);
        assert_shape(rules, false, true);
        let service = self.storage.service.read();
        let query = with_nationality_rule(Query::new(), rules).bind_user_address(account);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            service.registry,
            account,
            service_config(service, rules, scope_hash),
            query,
        );
        emit_custom_uniqueness_nullifier(
            self.context,
            verified.unique_identifier,
            [self.msg_sender().to_field(), round_id],
        );
    }

    #[external("private")]
    fn check_age_and_nationality(round_id: Field, scope_hash: Field, account: AztecAddress, _slot: Field, config: Field) {
        let rules = load_rules(self.context, account, config);
        assert_shape(rules, true, true);
        let service = self.storage.service.read();
        let query = with_nationality_rule(Query::new().age_min(rules.min_age), rules).bind_user_address(account);
        let verified = verify_zkpassport_proof_with_registry(
            self.context,
            service.registry,
            account,
            service_config(service, rules, scope_hash),
            query,
        );
        emit_custom_uniqueness_nullifier(
            self.context,
            verified.unique_identifier,
            [self.msg_sender().to_field(), round_id],
        );
    }

    #[external("utility")]
    unconstrained fn get_service() -> Service {
        self.storage.service.read()
    }
}
