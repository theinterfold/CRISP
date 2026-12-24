use crate::types::{Rules, Service};
use aztec::{context::PrivateContext, oracle::capsules, protocol::address::AztecAddress};
use crisp_aztec_lib::{constants::{NATIONALITY_NONE, NATIONALITY_OUT}, gate::capsule_slot};
use zkpassport_aztec_verifier::{constants::VERIFICATION_METHOD_ICAO_CHIP, query::Query, verify::ServiceConfig};

/// The rules behind `config`, which the voter hands over in a capsule.
pub fn load_rules(context: &mut PrivateContext, account: AztecAddress, config: Field) -> Rules {
    // Safety: untrusted input; the hash binds it to the round.
    let rules: Option<Rules> = unsafe { capsules::load(context.this_address(), capsule_slot(config), account) };
    assert(rules.is_some(), "missing ID rules capsule");
    let rules = rules.unwrap();
    assert_eq(rules.hash(), config, "rules are not the round's");
    rules
}

/// What a proof must be made for: this deployment's ZKPassport domain, the round's scope, and a document-bound (non-salted)
/// identifier, so that one document registers once per round. Only an eMRTD chip read is accepted, from the circuits release
/// `service.version` on.
pub fn service_config(service: Service, rules: Rules, scope_hash: Field) -> ServiceConfig {
    assert(!rules.allow_mock_documents | service.allow_mock_documents, "mock documents not allowed");
    let mut config = ServiceConfig::from_domain_hash(service.domain)
        .min_version(service.version)
        .validity_period(service.validity_period)
        .allow_method(VERIFICATION_METHOD_ICAO_CHIP);
    config.scope = scope_hash;
    config.dev_mode = rules.allow_mock_documents;
    config
}

/// The round names the entry point as well as the rules: refuse one that would leave a rule unchecked.
pub fn assert_shape(rules: Rules, with_age: bool, with_nationality: bool) {
    assert_eq(rules.min_age != 0, with_age, "wrong entry point for the age rule");
    assert(rules.nationality_mode <= NATIONALITY_OUT, "invalid nationality mode");
    assert_eq(rules.nationality_mode != NATIONALITY_NONE, with_nationality, "wrong entry point for the nationality rule");
    assert_eq(rules.nationality_commitment != 0, with_nationality, "nationality commitment does not match the mode");
}

/// The nationality list, given by its ZKPassport parameter commitment, as an inclusion or an exclusion list.
pub fn with_nationality_rule<let K: u32, let D: u32, let B: u32, let F: u32>(
    query: Query<K, D, B, F>,
    rules: Rules,
) -> Query<K + 1, D, B, F> {
    if rules.nationality_mode == NATIONALITY_OUT {
        query.nationality_out_commitment(rules.nationality_commitment)
    } else {
        query.nationality_in_commitment(rules.nationality_commitment)
    }
}
