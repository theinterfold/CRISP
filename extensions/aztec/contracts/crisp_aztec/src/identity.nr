use crate::types::{Config, RoundConfig};
use crisp_aztec_lib::constants::NATIONALITY_OUT;
use zkpassport_aztec_verifier::{constants::VERIFICATION_METHOD_ICAO_CHIP, query::Query, verify::ServiceConfig};

/// What a registration proof must be made for: this deployment's ZKPassport domain, the round's scope, and a
/// document-bound (non-salted) identifier so that one document registers once per round. Mock documents count only
/// when the round was opened with `allow_mock_documents`. Only an eMRTD chip read is accepted, from circuits releases
/// from `config.zkpassport_version` on.
pub fn service_config(config: Config, round: RoundConfig) -> ServiceConfig {
    let mut service = ServiceConfig::from_domain_hash(config.zkpassport_domain)
        .min_version(config.zkpassport_version)
        .validity_period(config.zkpassport_validity_period)
        .allow_method(VERIFICATION_METHOD_ICAO_CHIP);
    service.scope = round.scope_hash;
    service.dev_mode = round.allow_mock_documents;
    service
}

/// What a `register*` entry point may be called for: a round whose age and nationality rules are exactly the ones the
/// entry point proves.
pub fn assert_registration_shape(round: RoundConfig, with_age: bool, with_nationality: bool) {
    if with_age {
        assert(round.min_age != 0, "round has no age requirement");
    } else {
        assert(round.min_age == 0, "round requires an age proof");
    }
    if with_nationality {
        assert(round.nationality_mode != 0, "round has no nationality requirement");
    } else {
        assert(round.nationality_mode == 0, "round requires a nationality proof");
    }
}

/// The query's nationality check: the round's list, given by its ZKPassport parameter commitment, as an inclusion
/// (mode 1) or an exclusion (mode 2) list.
pub fn with_nationality_rule<let K: u32, let D: u32, let B: u32, let F: u32>(
    query: Query<K, D, B, F>,
    round: RoundConfig,
) -> Query<K + 1, D, B, F> {
    if round.nationality_mode == NATIONALITY_OUT {
        query.nationality_out_commitment(round.nationality_commitment)
    } else {
        query.nationality_in_commitment(round.nationality_commitment)
    }
}
