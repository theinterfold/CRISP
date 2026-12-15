// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::{
    passport::{
        tests::{gate, policy, terms, FIXTURE, FIXTURE_ACCOUNT, FIXTURE_DATE, FIXTURE_ROLLUP},
        Verdict,
    },
    *,
};
use crate::config::Config;
use alloy::primitives::Signature;
use std::collections::HashSet;

const ROUND: u64 = 5;
const NOW: u64 = 1_900_000_000;
const CALLER: &str = "203.0.113.7";

/// A directory of one open round and the staging tags it accepted.
pub(in crate::server) struct Directory {
    pub terms: Option<RoundTerms>,
    pub open: bool,
    pub tags: Mutex<HashSet<(U256, B256)>>,
}

impl Directory {
    pub fn accepting(tag: B256) -> Self {
        Self {
            terms: None,
            open: true,
            tags: Mutex::new(HashSet::from([(U256::from(ROUND), tag)])),
        }
    }
}

#[async_trait]
impl RoundDirectory for Directory {
    async fn open_round(&self, _: U256) -> Result<OpenRound, RoundRefusal> {
        if self.open {
            Ok(OpenRound {
                input_end: u64::MAX,
                terms: self.terms,
            })
        } else {
            Err(RoundRefusal::Closed("The input window has closed"))
        }
    }

    fn staging_tag_accepted(&self, e3_id: U256, tag: B256) -> eyre::Result<bool> {
        Ok(self.tags.lock().unwrap().contains(&(e3_id, tag)))
    }
}

pub(in crate::server) fn settings() -> FeeSettings {
    FeeSettings {
        fpc: U256::from(0x1111),
        l1_chain_id: 11_155_111,
        rollup_version: FIXTURE_ROLLUP,
        ttl_seconds: 1_500,
        round_budget: 300,
        daily_budget: 3_000,
        ticket_cost: 3,
        tickets_per_pass: 3,
        tickets_per_identifier: 2,
        passport: Some(PassportSettings {
            domain: U256::from(1),
            registry: U256::from(2),
            validity_seconds: 86_400,
            allow_mock_documents: false,
        }),
    }
}

pub(in crate::server) fn ledger() -> FeeLedger {
    FeeLedger::open(&sled::Config::new().temporary(true).open().unwrap()).unwrap()
}

pub(in crate::server) fn tag() -> B256 {
    B256::repeat_byte(0x7a)
}

pub(in crate::server) fn service(
    directory: Directory,
    passport: Option<PassportGate>,
) -> FeeTicketService {
    shared(Arc::new(directory), passport)
}

fn shared(directory: Arc<Directory>, passport: Option<PassportGate>) -> FeeTicketService {
    FeeTicketService::new(
        settings(),
        TicketSigner::new(PrivateKeySigner::random()),
        ledger(),
        directory,
        passport,
    )
}

/// A service whose round accepts the pass `tag()`, for the tests of other modules.
pub(in crate::server) fn cast_service() -> FeeTicketService {
    service(Directory::accepting(tag()), None)
}

pub(in crate::server) fn cast_body(tag: B256, account: &str) -> TicketBody {
    TicketBody {
        kind: "cast".to_owned(),
        e3_id: ROUND.to_string(),
        account: account.to_owned(),
        tag: Some(format!("{tag:#x}")),
        proof: None,
    }
}

fn account() -> String {
    format!("0x{:064x}", 0x2222)
}

fn register_body(account: U256) -> TicketBody {
    TicketBody {
        kind: "register".to_owned(),
        e3_id: ROUND.to_string(),
        account: format!("{account:#066x}"),
        tag: None,
        proof: Some(FIXTURE.trim().to_owned()),
    }
}

fn failure(result: Result<TicketResponse, FeeError>) -> String {
    match result {
        Err(error) => format!(
            "{}:{}",
            match error {
                FeeError::BadRequest(_) => 400,
                FeeError::Refused(_) => 403,
                FeeError::Limited(_) => 429,
                FeeError::Unavailable(_) => 503,
            },
            error.message()
        ),
        Ok(_) => panic!("expected a refusal"),
    }
}

fn registering(verdict: Verdict) -> FeeTicketService {
    let directory = Directory {
        terms: Some(terms()),
        ..Directory::accepting(tag())
    };
    let mut service = service(directory, Some(gate(verdict, policy())));
    service.settings.rollup_version = FIXTURE_ROLLUP;
    service
}

#[tokio::test]
async fn a_pass_the_server_accepted_gets_a_signed_ticket_for_its_account() {
    let service = cast_service();
    let ticket = service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();

    // The format of the shared API: decimal ids, decimal expiry on a 10-minute boundary, 64 bytes.
    let expires_at: u64 = ticket.expires_at.parse().unwrap();
    assert_eq!(expires_at, 1_900_001_400);
    assert_eq!(expires_at % 600, 0);
    let ticket_id = U256::from_str_radix(&ticket.ticket_id, 10).unwrap();
    assert!(ticket_id < (U256::from(1) << 248) && !ticket_id.is_zero());
    let signature = hex::decode(ticket.signature.trim_start_matches("0x")).unwrap();
    assert_eq!(signature.len(), 64);

    // The digest signed binds this account, this fee payer and this ticket.
    let facts = ticket::TicketFacts {
        fpc: service.settings.fpc,
        chain_id: service.settings.l1_chain_id,
        rollup_version: service.settings.rollup_version,
        account: U256::from(0x2222),
        ticket_id,
        expires_at,
    };
    let recovered = |facts: &ticket::TicketFacts| {
        [27u8, 28].into_iter().find_map(|v| {
            let mut bytes = signature.clone();
            bytes.push(v);
            Signature::from_raw(&bytes)
                .ok()?
                .recover_address_from_prehash(&facts.digest())
                .ok()
                .filter(|address| *address == service.signer.address())
        })
    };
    assert!(recovered(&facts).is_some());
    let other = ticket::TicketFacts {
        account: U256::from(0x2223),
        ..facts
    };
    assert!(recovered(&other).is_none());
}

#[tokio::test]
async fn a_tag_the_server_never_accepted_gets_nothing() {
    let service = cast_service();
    let unknown = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(B256::repeat_byte(1), &account()))
            .await,
    );
    assert!(unknown.starts_with("403:"), "{unknown}");
    // The same tag in another round is another credential.
    let mut elsewhere = cast_body(tag(), &account());
    elsewhere.e3_id = "6".to_owned();
    assert!(failure(service.issue_at(NOW, CALLER, &elsewhere).await).starts_with("403:"));
}

#[tokio::test]
async fn a_closed_round_gets_no_tickets() {
    let service = service(
        Directory {
            open: false,
            ..Directory::accepting(tag())
        },
        None,
    );
    let refused = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(
        refused.starts_with("403:") && refused.contains("closed"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_pass_gets_three_tickets_and_the_fourth_is_a_429() {
    let service = cast_service();
    for _ in 0..3 {
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await
            .unwrap();
    }
    let fourth = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(fourth.starts_with("429:"), "{fourth}");
}

#[tokio::test]
async fn the_round_and_the_day_have_hard_budgets() {
    // 100 tickets of 3 units fill a round of 300; the next is a 429 whatever the credential.
    let directory = Arc::new(Directory::accepting(tag()));
    for byte in 1..=4u8 {
        directory
            .tags
            .lock()
            .unwrap()
            .insert((U256::from(ROUND), B256::repeat_byte(byte)));
    }
    let mut service = shared(directory, None);
    service.settings.round_budget = 9;
    for byte in 1..=3u8 {
        service
            .issue_at(NOW, CALLER, &cast_body(B256::repeat_byte(byte), &account()))
            .await
            .unwrap();
    }
    let spent = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(B256::repeat_byte(4), &account()))
            .await,
    );
    assert!(
        spent.starts_with("429:") && spent.contains("round"),
        "{spent}"
    );

    // The day: another round of the same server shares it, and it renews at midnight UTC.
    let mut service = cast_service();
    service.settings.daily_budget = 3;
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    let spent = failure(
        service
            .issue_at(NOW + 60, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(
        spent.starts_with("429:") && spent.contains("daily"),
        "{spent}"
    );
    let tomorrow = NOW - NOW % 86_400 + 86_400;
    service
        .issue_at(tomorrow, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
}

#[tokio::test]
async fn one_caller_cannot_ask_without_limit() {
    let mut service = cast_service();
    service.limiter = RateLimiter::with_limits(2, 100);
    for _ in 0..2 {
        // Refused for the credential's limit or not, each asks.
        let _ = service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await;
    }
    let third = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(
        third.starts_with("429:") && third.contains("slow down"),
        "{third}"
    );
    // Another caller has its own window.
    service
        .issue_at(NOW, "198.51.100.1", &cast_body(tag(), &account()))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_request_that_is_not_well_formed_is_a_400() {
    let service = cast_service();
    let mut bodies = Vec::new();
    for account in [
        "0x1234".to_owned(),
        format!("0x{}", "ff".repeat(32)),
        format!("0x{}", "00".repeat(32)),
        format!("0x{}", "zz".repeat(32)),
        // The field modulus itself.
        format!("{:#066x}", poseidon2::FIELD_MODULUS),
    ] {
        bodies.push(cast_body(tag(), &account));
    }
    let mut no_tag = cast_body(tag(), &account());
    no_tag.tag = None;
    bodies.push(no_tag);
    let mut short_tag = cast_body(tag(), &account());
    short_tag.tag = Some("0x1234".to_owned());
    bodies.push(short_tag);
    let mut bad_round = cast_body(tag(), &account());
    bad_round.e3_id = "five".to_owned();
    bodies.push(bad_round);
    let mut bad_kind = cast_body(tag(), &account());
    bad_kind.kind = "vote".to_owned();
    bodies.push(bad_kind);
    let mut no_proof = register_body(U256::from(1));
    no_proof.proof = None;
    bodies.push(no_proof);
    for body in bodies {
        let refused = failure(service.issue_at(NOW, CALLER, &body).await);
        assert!(refused.starts_with("400:"), "{body:?}: {refused}");
    }
    // The largest field element is an account.
    let top = format!("{:#066x}", poseidon2::FIELD_MODULUS - U256::from(1));
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &top))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_registration_proof_gets_two_tickets_a_round() {
    let service = registering(Verdict::Valid);
    let at = FIXTURE_DATE + 100;
    for _ in 0..2 {
        let ticket = service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await
            .unwrap();
        assert_eq!(ticket.expires_at.parse::<u64>().unwrap() % 600, 0);
    }
    let third = failure(
        service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(third.starts_with("429:"), "{third}");
    // The cap is the document's, not the account's: a throwaway account does not reset it.
    let throwaway = failure(
        service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(throwaway.starts_with("429:"));
}

#[tokio::test]
async fn a_registration_proof_is_checked_before_a_ticket_is_signed() {
    let at = FIXTURE_DATE + 100;
    // Bound to another account.
    let service = registering(Verdict::Valid);
    let refused = failure(
        service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT + U256::from(1)))
            .await,
    );
    assert!(
        refused.starts_with("403:") && refused.contains("bound"),
        "{refused}"
    );
    // A proof that does not verify.
    let service = registering(Verdict::Invalid);
    let refused = failure(
        service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(
        refused.starts_with("403:") && refused.contains("does not verify"),
        "{refused}"
    );
    // Nothing was counted for either, so the real proof still has its tickets.
    let service = registering(Verdict::Valid);
    service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    // Not a capsule.
    let mut junk = register_body(FIXTURE_ACCOUNT);
    junk.proof = Some("0x1234".to_owned());
    assert!(failure(service.issue_at(at, CALLER, &junk).await).starts_with("400:"));
}

#[tokio::test]
async fn a_spent_budget_stops_registrations_before_the_proof_is_checked() {
    let mut service = registering(Verdict::Valid);
    service.settings.round_budget = 3;
    let at = FIXTURE_DATE + 100;
    service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    // A junk proof would be a 400; with the budget spent it is a 429 without being read.
    let mut junk = register_body(FIXTURE_ACCOUNT);
    junk.proof = Some("0x12".to_owned());
    assert!(failure(service.issue_at(at, CALLER, &junk).await).starts_with("429:"));
}

#[tokio::test]
async fn registrations_need_a_configured_passport_and_a_program_that_has_one() {
    let at = FIXTURE_DATE + 100;
    // No ZKPassport configuration.
    let service = service(Directory::accepting(tag()), None);
    let refused = failure(
        service
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(refused.starts_with("503:"), "{refused}");
    // A program whose rounds have no registration proof (`aztec-votes`).
    let votes = service_with_gate(Directory::accepting(tag()));
    let refused = failure(
        votes
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(refused.starts_with("400:"), "{refused}");
}

fn service_with_gate(directory: Directory) -> FeeTicketService {
    service(directory, Some(gate(Verdict::Valid, policy())))
}

#[test]
fn the_config_names_the_fee_payer_for_clients_to_check() {
    let service = cast_service();
    assert_eq!(
        service.config(),
        FeeConfigResponse {
            fpc: format!("0x{:064x}", 0x1111),
            chain_id: 11_155_111,
            rollup_version: FIXTURE_ROLLUP,
        }
    );
}

#[test]
fn a_hostname_is_hashed_as_the_sdk_does() {
    // `getScopeHash("crisp-aztec.local")` of @zkpassport/utils: SHA-256 without its last byte.
    let digest = Sha256::digest(b"crisp-aztec.local");
    assert_eq!(
        sha256_to_field(b"crisp-aztec.local"),
        U256::from_be_slice(&digest[..31])
    );
}

fn config(extra: serde_json::Value) -> Config {
    let mut base = serde_json::json!({
        "program_server_url": "http://127.0.0.1:3000",
        "interfold_server_url": "http://127.0.0.1:4000",
        // The anvil account 0 key: the attestation key.
        "private_key": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        "http_rpc_url": "http://127.0.0.1:8545",
        "ws_rpc_url": "ws://127.0.0.1:8545",
        "interfold_address": "0x1",
        "e3_program_address": "0x2",
        "ciphernode_registry_address": "0x3",
        "fee_token_address": "0x4",
        "chain_id": 11_155_111,
        "e3_param_set": 0,
        "e3_committee_size": 0,
        "e3_duration": 3_600,
        "e3_compute_provider_name": "test",
        "e3_compute_provider_parallel": false,
        "e3_compute_provider_batch_size": 1,
        "program_kind": "aztec",
        "fee_ticket_key": "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        "fee_fpc_address": format!("0x{:064x}", 0x1111),
        "fee_l1_chain_id": 11_155_111,
        "fee_rollup_version": 679_261_766,
        "fee_round_budget_fj": 3_000,
        "fee_daily_budget_fj": 30_000,
    });
    base.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::from_value(base).unwrap()
}

fn refused(extra: serde_json::Value) -> String {
    format!(
        "{:#}",
        FeeSettings::from_config(&config(extra)).unwrap_err()
    )
}

#[test]
fn the_issuer_is_off_without_a_ticket_key_and_on_with_the_documented_defaults() {
    let off = serde_json::json!({ "fee_ticket_key": null });
    assert!(FeeSettings::from_config(&config(off)).unwrap().is_none());
    let blank = serde_json::json!({ "fee_ticket_key": "  " });
    assert!(FeeSettings::from_config(&config(blank)).unwrap().is_none());

    let on = FeeSettings::from_config(&config(serde_json::json!({})))
        .unwrap()
        .unwrap();
    assert_eq!(on.fpc, U256::from(0x1111));
    assert_eq!(
        (
            on.ttl_seconds,
            on.ticket_cost,
            on.tickets_per_pass,
            on.tickets_per_identifier
        ),
        (1_500, 3, 3, 2)
    );
    assert!(
        on.passport.is_none(),
        "registrations need the ZKPassport domain"
    );
}

#[test]
fn the_issuer_refuses_to_start_half_configured() {
    for missing in [
        "fee_fpc_address",
        "fee_l1_chain_id",
        "fee_rollup_version",
        "fee_round_budget_fj",
        "fee_daily_budget_fj",
    ] {
        let refusal = refused(serde_json::json!({ missing: null }));
        assert!(
            refusal.contains(&missing.to_uppercase()),
            "{missing}: {refusal}"
        );
    }
    // The ticket key is not the attestation key.
    let same = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    assert!(refused(serde_json::json!({ "fee_ticket_key": same })).contains("must not be"));
    assert!(refused(serde_json::json!({ "fee_ticket_key": "nope" })).contains("secp256k1"));
    // An address that is not a field element.
    for address in [
        format!("0x{}", "ff".repeat(32)),
        "0x1234".to_owned(),
        format!("0x{}", "00".repeat(32)),
    ] {
        assert!(
            refused(serde_json::json!({ "fee_fpc_address": address })).contains("FEE_FPC_ADDRESS")
        );
    }
    // Budgets that cover no ticket, a TTL with no room for the rounding and the proving.
    assert!(
        refused(serde_json::json!({ "fee_round_budget_fj": 2 })).contains("at least one ticket")
    );
    assert!(
        refused(serde_json::json!({ "fee_ticket_ttl_seconds": 600 }))
            .contains("FEE_TICKET_TTL_SECONDS")
    );
    assert!(
        refused(serde_json::json!({ "fee_ticket_ttl_seconds": 86_400 }))
            .contains("FEE_TICKET_TTL_SECONDS")
    );
    assert!(refused(serde_json::json!({ "fee_tickets_per_pass": 0 })).contains("greater than zero"));
    // It serves Aztec programs only.
    assert!(refused(serde_json::json!({ "program_kind": "crisp" })).contains("PROGRAM_KIND"));
}

#[test]
fn mock_documents_are_refused_on_mainnet_and_registrations_need_the_registry_of_the_network() {
    let mainnet = refused(serde_json::json!({
        "fee_allow_mock_documents": true, "fee_l1_chain_id": 1, "fee_rollup_version": 2_070_860_440u64,
    }));
    assert!(mainnet.contains("mainnet"), "{mainnet}");
    // On the testnet they may be allowed.
    let testnet = FeeSettings::from_config(&config(serde_json::json!({
        "fee_allow_mock_documents": true, "fee_zkpassport_domain": "crisp-aztec.local",
    })))
    .unwrap()
    .unwrap();
    let passport = testnet.passport.unwrap();
    assert!(passport.allow_mock_documents);
    assert_eq!(passport.registry, TESTNET_REGISTRY);
    assert_eq!(passport.domain, sha256_to_field(b"crisp-aztec.local"));
    assert_eq!(passport.validity_seconds, 604_800);
    // A hostname is lowercased as the SDK lowercases it; the hash the contract holds is taken as is.
    let upper = FeeSettings::from_config(&config(
        serde_json::json!({ "fee_zkpassport_domain": "Crisp-Aztec.Local" }),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(upper.passport.unwrap().domain, passport.domain);
    let hash = format!("{:#066x}", passport.domain);
    let by_hash = FeeSettings::from_config(&config(
        serde_json::json!({ "fee_zkpassport_domain": hash }),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(by_hash.passport.unwrap().domain, passport.domain);
    // Mainnet has its own registry, and any other network has none by default.
    let main = FeeSettings::from_config(&config(serde_json::json!({
        "fee_l1_chain_id": 1, "fee_rollup_version": 2_070_860_440u64, "fee_zkpassport_domain": "example.com",
    })))
    .unwrap()
    .unwrap();
    assert_eq!(main.passport.unwrap().registry, MAINNET_REGISTRY);
    let elsewhere = refused(serde_json::json!({
        "fee_l1_chain_id": 31_337, "fee_rollup_version": 1, "fee_zkpassport_domain": "example.com",
    }));
    assert!(elsewhere.contains("FEE_ZKPASSPORT_REGISTRY"), "{elsewhere}");
    assert!(
        refused(serde_json::json!({ "fee_zkpassport_domain": "https://example.com" }))
            .contains("hostname")
    );
    // `aztec-votes` registers without a proof.
    assert!(refused(serde_json::json!({
        "program_kind": "aztec-votes", "fee_zkpassport_domain": "example.com",
    }))
    .contains("PROGRAM_KIND=aztec"));
}
