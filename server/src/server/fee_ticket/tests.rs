// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::{
    chain::tests::{chain, policy as chain_policy, CRISP, ROUND_ID},
    passport::{
        tests::{
            fixture, gate, policy, terms, FIXTURE, FIXTURE_ACCOUNT, FIXTURE_DATE, FIXTURE_ROLLUP,
        },
        Verdict,
    },
    *,
};
use crate::config::Config;
use alloy::primitives::Signature;
use std::sync::atomic::AtomicUsize;

/// The round of the tests: its id is `ROUND_ID`.
const ROUND: u64 = ROUND_ID;
const NOW: u64 = 1_900_000_000;
const CALLER: &str = "203.0.113.7";
const FJ: u128 = WEI_PER_FJ;

/// A directory of one open round and the staging tags it accepted.
pub(in crate::server) struct Directory {
    pub terms: Option<RoundTerms>,
    pub open: bool,
    pub allow_mock_documents: bool,
    pub tags: Mutex<HashMap<(U256, B256), TagFacts>>,
    /// What the server's own index holds: the census size and the next input index.
    pub indexed: Mutex<(Option<u32>, Option<u32>)>,
    /// How many reads of the index fail before they work.
    pub failing_reads: AtomicUsize,
    /// What each background pass finds, one step per pass (the census is the first tree read): the
    /// census index agrees with the node, disagrees with it, or cannot be read. Agrees once spent.
    pub passes: Mutex<std::collections::VecDeque<Pass>>,
}

/// What one pass of the background check finds.
#[derive(Clone, Copy)]
pub enum Pass {
    Agree,
    Disagree,
    Unread,
}

impl Directory {
    pub fn accepting(tag: B256) -> Self {
        let directory = Self {
            terms: None,
            open: true,
            allow_mock_documents: false,
            tags: Mutex::default(),
            indexed: Mutex::default(),
            failing_reads: AtomicUsize::new(0),
            passes: Mutex::default(),
        };
        directory.add(tag);
        directory
    }

    pub fn add(&self, tag: B256) {
        self.tags
            .lock()
            .unwrap()
            .insert((U256::from(ROUND), tag), TagFacts { committed: false });
    }

    pub fn commit(&self, tag: B256) {
        self.tags
            .lock()
            .unwrap()
            .get_mut(&(U256::from(ROUND), tag))
            .unwrap()
            .committed = true;
    }
}

#[async_trait]
impl RoundDirectory for Directory {
    async fn open_round(&self, _: U256) -> Result<OpenRound, RoundRefusal> {
        if self.open {
            Ok(OpenRound {
                input_end: u64::MAX,
                terms: self.terms,
                allow_mock_documents: self.allow_mock_documents,
            })
        } else {
            Err(RoundRefusal::Closed("The input window has closed"))
        }
    }

    async fn staging_tag(&self, e3_id: U256, tag: B256) -> eyre::Result<Option<TagFacts>> {
        Ok(self.tags.lock().unwrap().get(&(e3_id, tag)).copied())
    }

    async fn indexed_count(&self, tree: Tree, _: U256) -> eyre::Result<Option<u32>> {
        let failing = self.failing_reads.load(Ordering::Relaxed);
        if failing > 0 {
            if failing != usize::MAX {
                self.failing_reads.store(failing - 1, Ordering::Relaxed);
            }
            eyre::bail!("the index is not readable");
        }
        if tree == Tree::Census {
            let step = self.passes.lock().unwrap().pop_front();
            match step {
                Some(Pass::Disagree) => return Ok(Some(0)),
                Some(Pass::Unread) => return Err(eyre::eyre!("the index is not readable")),
                Some(Pass::Agree) | None => {}
            }
        }
        let indexed = self.indexed.lock().unwrap();
        Ok(match tree {
            Tree::Census => indexed.0,
            Tree::Inputs => indexed.1,
        })
    }
}

/// The settings of the tests: a round budget of 30 Fee Juice, a day of 300, 30 % of the round kept for registrations, no slack.
pub(in crate::server) fn settings() -> FeeSettings {
    FeeSettings {
        fpc: U256::from(0x1111),
        l1_chain_id: 11_155_111,
        rollup_version: FIXTURE_ROLLUP,
        ttl_seconds: 1_500,
        round_budget: 30 * FJ,
        daily_budget: 300 * FJ,
        reserved_percent: 30,
        reissues_per_pass: 2,
        reissues_per_identifier: 1,
        index_slack: 0,
        selfcheck: None,
        verify_slots: 4,
        count_slots: (22, 26),
        fee_override: (None, None),
        allow_mock_documents: false,
        passport: Some(PassportSettings {
            domain: U256::from(1),
            registry: U256::from(2),
            validity_seconds: 86_400,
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
    shared(Arc::new(directory), passport, 0, 0)
}

fn shared(
    directory: Arc<Directory>,
    passport: Option<PassportGate>,
    census: u32,
    inputs: u32,
) -> FeeTicketService {
    built(directory, passport, census, inputs).0
}

/// A service, and the node storage it reads, for a test that puts nullifiers on chain.
fn built(
    directory: Arc<Directory>,
    passport: Option<PassportGate>,
    census: u32,
    inputs: u32,
) -> (FeeTicketService, Arc<registry::tests::MemoryStorage>) {
    let (storage, chain) = chain(chain_policy(), census, inputs, (None, None));
    let service = FeeTicketService::new(
        settings(),
        TicketSigner::new(PrivateKeySigner::random()),
        ledger(),
        directory,
        chain,
        passport,
    );
    (service, storage)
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
    service(directory, Some(gate(verdict, policy())))
}

#[tokio::test]
async fn a_pass_the_server_accepted_gets_a_signed_ticket_for_its_account_and_its_action() {
    let service = cast_service();
    let ticket = service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();

    // The format of the shared API: decimal ids, decimal expiry on a 10-minute boundary, the limits
    // the transaction must declare, 64 bytes of signature.
    let expires_at: u64 = ticket.expires_at.parse().unwrap();
    assert_eq!(expires_at, 1_900_001_400);
    assert_eq!(expires_at % 600, 0);
    let ticket_id = U256::from_str_radix(&ticket.ticket_id, 10).unwrap();
    assert!(ticket_id < (U256::from(1) << 248) && !ticket_id.is_zero());
    // An empty input tree: no hash to compute, the cheapest cast.
    assert_eq!(ticket.max_l2_gas, "1020000");
    assert_eq!(ticket.max_da_gas, "1264");
    let signature = hex::decode(ticket.signature.trim_start_matches("0x")).unwrap();
    assert_eq!(signature.len(), 64);

    // The digest signed binds this account, this fee payer, this ticket and these limits.
    let facts = ticket::TicketFacts {
        fpc: service.settings.fpc,
        chain_id: service.settings.l1_chain_id,
        rollup_version: service.settings.rollup_version,
        account: U256::from(0x2222),
        ticket_id,
        expires_at,
        max_l2_gas: 1_020_000,
        max_da_gas: 1_264,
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
    for other in [
        ticket::TicketFacts {
            account: U256::from(0x2223),
            ..facts
        },
        ticket::TicketFacts {
            max_l2_gas: 6_500_000,
            ..facts
        },
        ticket::TicketFacts {
            max_da_gas: 2_560,
            ..facts
        },
    ] {
        assert!(recovered(&other).is_none());
    }
}

#[tokio::test]
async fn the_limits_follow_how_full_the_tree_is() {
    let at = |census, inputs| {
        let service = shared(Arc::new(Directory::accepting(tag())), None, census, inputs);
        async move {
            service
                .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
                .await
                .unwrap()
        }
    };
    // Input 7 has three trailing ones: the next leaf computes four hashes (the leaf's own and three).
    let cast = at(0, 7).await;
    assert_eq!(
        cast.max_l2_gas,
        ((850_000 + 3 * 276_000) * 12 / 10).to_string()
    );
    // The last leaf of a full round: capped by what the policy admits.
    let last = at(0, 65_535).await;
    assert_eq!(last.max_l2_gas, "6319200");
}

#[tokio::test]
async fn a_registration_is_sized_by_the_census() {
    let directory = Directory {
        terms: Some(terms()),
        ..Directory::accepting(tag())
    };
    let service = shared(
        Arc::new(directory),
        Some(gate(Verdict::Valid, policy())),
        // Seven census leaves: the next index is 0b111, three bits set.
        7,
        0,
    );
    let ticket = service
        .issue_at(FIXTURE_DATE + 100, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    // Three bits set, thirteen clear: the hashes and the stores of the lean insert.
    assert_eq!(
        ticket.max_l2_gas,
        ((850_000 + 3 * 276_000 + 13 * 33_140) * 12 / 10).to_string()
    );
    assert_eq!(ticket.max_da_gas, (1_200 + 13 * 64).to_string());
}

#[tokio::test]
async fn the_limits_leave_room_for_the_leaves_added_before_inclusion() {
    let mut service = cast_service();
    service.settings.index_slack = 15;
    // From an empty tree to index 15 is four trailing ones.
    let ticket = service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    assert_eq!(
        ticket.max_l2_gas,
        ((850_000 + 4 * 276_000) * 12 / 10).to_string()
    );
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

/// One ticket a pass. A second only when the first expired, at most twice, and never once the input
/// it was for is committed.
#[tokio::test]
async fn a_pass_gets_one_ticket_and_another_only_after_it_expired_unused() {
    let directory = Arc::new(Directory::accepting(tag()));
    let service = shared(directory.clone(), None, 0, 0);
    let ask = |at: u64| {
        let (service, body) = (&service, cast_body(tag(), &account()));
        async move { service.issue_at(at, CALLER, &body).await }
    };
    let first = ask(NOW).await.unwrap();
    let expiry: u64 = first.expires_at.parse().unwrap();

    // Still valid: use it.
    let outstanding = failure(ask(expiry - 1).await);
    assert!(
        outstanding.starts_with("429:") && outstanding.contains("still valid"),
        "{outstanding}"
    );
    // Expired, so unused: another, and one more, and then no more.
    let second = ask(expiry + 1).await.unwrap();
    let expiry: u64 = second.expires_at.parse().unwrap();
    assert!(expiry > first.expires_at.parse::<u64>().unwrap());
    let third = ask(expiry + 1).await.unwrap();
    let expiry: u64 = third.expires_at.parse().unwrap();
    let fourth = failure(ask(expiry + 1).await);
    assert!(
        fourth.starts_with("429:") && fourth.contains("all the tickets"),
        "{fourth}"
    );

    // A pass whose input was committed needs none, expired ticket or not.
    let other = B256::repeat_byte(9);
    directory.add(other);
    let body = cast_body(other, &account());
    service.issue_at(NOW, CALLER, &body).await.unwrap();
    directory.commit(other);
    let committed = failure(service.issue_at(NOW + 10_000, CALLER, &body).await);
    assert!(
        committed.starts_with("403:") && committed.contains("committed"),
        "{committed}"
    );
}

#[tokio::test]
async fn rounds_that_accept_mock_documents_get_cast_tickets_only_where_the_operator_allows_it() {
    let mock = || Directory {
        allow_mock_documents: true,
        ..Directory::accepting(tag())
    };
    let body = cast_body(tag(), &account());
    // The default: no.
    let refused = failure(service(mock(), None).issue_at(NOW, CALLER, &body).await);
    assert!(
        refused.starts_with("403:") && refused.contains("mock"),
        "{refused}"
    );
    // Allowed on a testnet.
    let mut testnet = service(mock(), None);
    testnet.settings.allow_mock_documents = true;
    testnet.issue_at(NOW, CALLER, &body).await.unwrap();
    // Never on mainnet, whatever the flag says (startup refuses the flag there too).
    let mut mainnet = service(mock(), None);
    mainnet.settings.allow_mock_documents = true;
    mainnet.settings.l1_chain_id = 1;
    assert!(failure(mainnet.issue_at(NOW, CALLER, &body).await).starts_with("403:"));
    // A round of real documents is served as ever.
    cast_service().issue_at(NOW, CALLER, &body).await.unwrap();
}

#[tokio::test]
async fn the_round_and_the_day_have_hard_budgets_in_fee_juice() {
    // A cast at an empty tree can cost 1 020 000 · 3e12 + 1264 · 1e9 wei: 3.06 Fee Juice.
    // 30 of them fit 9 tickets of the priority class.
    let directory = Arc::new(Directory::accepting(tag()));
    for byte in 1..=11u8 {
        directory.add(B256::repeat_byte(byte));
    }
    let mut service = shared(directory, None, 0, 0);
    service.settings.reserved_percent = 1;
    for byte in 1..=9u8 {
        service
            .issue_at(NOW, CALLER, &cast_body(B256::repeat_byte(byte), &account()))
            .await
            .unwrap();
    }
    let spent = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(B256::repeat_byte(10), &account()))
            .await,
    );
    assert!(
        spent.starts_with("429:") && spent.contains("round"),
        "{spent}"
    );

    // The day: every round shares it, and it renews at midnight UTC.
    let directory = Arc::new(Directory::accepting(tag()));
    directory.add(B256::repeat_byte(3));
    let mut service = shared(directory, None, 0, 0);
    service.settings.daily_budget = 4 * FJ;
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    let other = cast_body(B256::repeat_byte(3), &account());
    let day = failure(service.issue_at(NOW + 60, CALLER, &other).await);
    assert!(day.starts_with("429:") && day.contains("daily"), "{day}");
    let tomorrow = NOW - NOW % 86_400 + 86_400;
    service.issue_at(tomorrow, CALLER, &other).await.unwrap();
}

/// What is kept back of a round's budget is for registrations alone: a mask looks like a first
/// ballot, so no cast can use it, whatever the slot.
#[tokio::test]
async fn only_registrations_can_use_the_share_kept_back() {
    let directory = Arc::new(Directory {
        terms: Some(terms()),
        ..Directory::accepting(tag())
    });
    for byte in 1..=12u8 {
        directory.add(B256::repeat_byte(byte));
    }
    let service = shared(directory, Some(gate(Verdict::Valid, policy())), 0, 0);
    let ask = |byte: u8| {
        let service = &service;
        async move {
            service
                .issue_at(
                    FIXTURE_DATE + 100,
                    CALLER,
                    &cast_body(B256::repeat_byte(byte), &account()),
                )
                .await
        }
    };
    // 70 % of 30 Fee Juice is 21: six casts of 3.06 (a seventh would make 21.4).
    for byte in 1..=6 {
        ask(byte).await.unwrap();
    }
    let reserved = failure(ask(7).await);
    assert!(
        reserved.starts_with("429:") && reserved.contains("kept for"),
        "{reserved}"
    );
    assert_eq!(
        service
            .ledger
            .last(U256::from(ROUND), Credential::Pass(B256::repeat_byte(7)))
            .unwrap(),
        None
    );
    // The rest is for a registration, which costs 4.97 Fee Juice and still fits.
    service
        .issue_at(FIXTURE_DATE + 100, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
}

#[tokio::test]
async fn one_caller_cannot_ask_without_limit_and_a_v6_prefix_is_one_caller() {
    let mut service = cast_service();
    service.limiter = RateLimiter::with_limits(2, usize::MAX);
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
    // Another IPv4 caller has its own window.
    let _ = service
        .issue_at(NOW, "198.51.100.1", &cast_body(tag(), &account()))
        .await;

    // Addresses of one /64 share one: an attacker with a prefix has no end of addresses.
    for host in ["2001:db8:1:2::1", "2001:db8:1:2::2"] {
        let _ = service
            .issue_at(NOW, host, &cast_body(tag(), &account()))
            .await;
    }
    let same_prefix = failure(
        service
            .issue_at(
                NOW,
                "2001:db8:1:2:ffff:ffff:ffff:ffff",
                &cast_body(tag(), &account()),
            )
            .await,
    );
    assert!(same_prefix.contains("slow down"), "{same_prefix}");
    let other_prefix = service
        .issue_at(NOW, "2001:db8:1:3::1", &cast_body(tag(), &account()))
        .await;
    assert!(!matches!(&other_prefix, Err(FeeError::Limited(m)) if m.contains("slow down")));
}

#[test]
fn callers_are_bucketed_by_address_or_v6_prefix() {
    assert_eq!(rate_bucket("203.0.113.7"), "203.0.113.7");
    assert_eq!(rate_bucket("203.0.113.7:4567"), "203.0.113.7");
    assert_eq!(rate_bucket("::ffff:203.0.113.7"), "203.0.113.7");
    assert_eq!(
        rate_bucket("[2001:db8:1:2::9]:80"),
        "2001:0db8:0001:0002::/64"
    );
    assert_eq!(
        rate_bucket("2001:db8:1:2:aaaa:bbbb:cccc:dddd"),
        "2001:0db8:0001:0002::/64"
    );
    assert_ne!(
        rate_bucket("2001:db8:1:3::1"),
        rate_bucket("2001:db8:1:2::1")
    );
    assert_eq!(rate_bucket("unknown"), "unknown");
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
async fn a_registration_proof_gets_a_ticket_and_one_more_after_it_expired() {
    let service = registering(Verdict::Valid);
    let at = FIXTURE_DATE + 100;
    let first = service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    assert_eq!(first.expires_at.parse::<u64>().unwrap() % 600, 0);
    // The cap is the document's, not the account's: a throwaway account does not renew it, and the
    // ticket in hand is still good.
    let again = failure(
        service
            .issue_at(at + 60, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(
        again.starts_with("429:") && again.contains("still valid"),
        "{again}"
    );
    let later = first.expires_at.parse::<u64>().unwrap() + 1;
    let second = service
        .issue_at(later, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    // And no third, whenever it is asked for.
    let last = failure(
        service
            .issue_at(
                second.expires_at.parse::<u64>().unwrap() + 3_600,
                CALLER,
                &register_body(FIXTURE_ACCOUNT),
            )
            .await,
    );
    assert!(
        last.starts_with("429:") && last.contains("all the tickets"),
        "{last}"
    );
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
    // Nothing was counted for either, so the real proof still has its ticket.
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
    // One registration costs 2.88 Fee Juice at the first leaf (the census is empty: 1200 + 16 · 64 DA gas).
    service.settings.round_budget = 5 * FJ;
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
    let votes = self::service(
        Directory::accepting(tag()),
        Some(gate(Verdict::Valid, policy())),
    );
    let refused = failure(
        votes
            .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(refused.starts_with("400:"), "{refused}");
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

#[test]
fn fee_juice_amounts_are_decimal_whole_units() {
    assert_eq!(parse_fj("300", "x").unwrap(), 300 * FJ);
    assert_eq!(parse_fj("12.5", "x").unwrap(), 12 * FJ + FJ / 2);
    assert_eq!(parse_fj("0.000000000000000001", "x").unwrap(), 1);
    for bad in [
        "",
        "-1",
        "1e3",
        ".5",
        "1.0000000000000000001",
        "ten",
        "1_000",
    ] {
        assert!(parse_fj(bad, "x").is_err(), "{bad}");
    }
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
        "fee_round_budget_fj": "300",
        "fee_daily_budget_fj": "3000",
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
    assert_eq!((on.round_budget, on.daily_budget), (300 * FJ, 3000 * FJ));
    assert_eq!(
        (
            on.ttl_seconds,
            on.reserved_percent,
            on.reissues_per_pass,
            on.reissues_per_identifier,
            on.index_slack,
            on.verify_slots
        ),
        (1_500, 30, 2, 1, 32, 4)
    );
    assert!(
        on.passport.is_none(),
        "registrations need the ZKPassport domain"
    );
    // 30 % of the round is kept back.
    assert_eq!(on.ordinary_round_budget(), 210 * FJ);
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
    // Budgets that are not amounts, a reserve that is nothing or everything, a TTL with no room for
    // the rounding and the proving, no verification slots.
    assert!(
        refused(serde_json::json!({ "fee_round_budget_fj": "lots" }))
            .contains("amount of Fee Juice")
    );
    assert!(
        refused(serde_json::json!({ "fee_daily_budget_fj": "0" })).contains("greater than zero")
    );
    for share in [0, 91] {
        assert!(
            refused(serde_json::json!({ "fee_reserved_share_percent": share }))
                .contains("RESERVED")
        );
    }
    assert!(
        refused(serde_json::json!({ "fee_ticket_ttl_seconds": 600 }))
            .contains("FEE_TICKET_TTL_SECONDS")
    );
    assert!(
        refused(serde_json::json!({ "fee_ticket_ttl_seconds": 86_400 }))
            .contains("FEE_TICKET_TTL_SECONDS")
    );
    assert!(refused(serde_json::json!({ "fee_verify_slots": 0 })).contains("FEE_VERIFY_SLOTS"));
    assert!(
        refused(serde_json::json!({ "fee_max_fee_per_l2_gas": "0" }))
            .contains("FEE_MAX_FEE_PER_L2_GAS")
    );
    // It serves Aztec programs only.
    assert!(refused(serde_json::json!({ "program_kind": "crisp" })).contains("PROGRAM_KIND"));
    // `aztec-votes` keeps its trees another way: the issuer refuses to start with it, naming why.
    let votes = refused(serde_json::json!({ "program_kind": "aztec-votes" }));
    assert!(
        votes.contains("PROGRAM_KIND=aztec") && votes.contains("CrispAztecVotes"),
        "{votes}"
    );
    assert!(refused(serde_json::json!({ "program_kind": "aztec-list" })).contains("CrispAztecList"));
    assert!(
        refused(serde_json::json!({ "program_kind": "aztec-gated" })).contains("CrispAztecGated")
    );
}

/// A budget below one ticket at the policy's ceiling could never issue the dearest ticket.
#[test]
fn a_budget_that_cannot_cover_one_maximal_ticket_stops_the_start() {
    let policy = chain_policy();
    // 6.5M · 3e12 + 2560 · 1e9 wei: 19.5 Fee Juice.
    let on = |round: &str, day: &str| {
        FeeSettings::from_config(&config(
            serde_json::json!({ "fee_round_budget_fj": round, "fee_daily_budget_fj": day }),
        ))
        .unwrap()
        .unwrap()
    };
    assert!(on("20", "20").ensure_budgets_cover(&policy).is_ok());
    let round = on("19", "20")
        .ensure_budgets_cover(&policy)
        .unwrap_err()
        .to_string();
    assert!(round.contains("cannot cover one ticket"), "{round}");
    assert!(on("20", "19").ensure_budgets_cover(&policy).is_err());
    // Counted at the operator's prices when it sets them.
    let cheap = Policy {
        max_fee_per_l2_gas: 1_000_000_000_000,
        ..policy
    };
    assert!(on("7", "7").ensure_budgets_cover(&cheap).is_ok());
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
    assert!(testnet.serves_mock_rounds());
    let passport = testnet.passport.unwrap();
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
    assert!(!main.serves_mock_rounds());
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

/// Made-up round ids must not each cost a read of Interfold: a refusal is remembered for a minute and
/// the memory cannot be grown without bound.
#[test]
fn a_refused_round_is_remembered_for_a_short_time_in_bounded_memory() {
    let start = Instant::now();
    let mut cache = RefusalCache::new(Duration::from_secs(60), 3);
    assert_eq!(cache.get(U256::from(1), start), None);
    cache.insert(U256::from(1), "closed", start);
    assert_eq!(
        cache.get(U256::from(1), start + Duration::from_secs(59)),
        Some("closed")
    );
    assert_eq!(
        cache.get(U256::from(1), start + Duration::from_secs(60)),
        None
    );
    // Past its capacity it starts again rather than grow.
    for id in 2..=4 {
        cache.insert(U256::from(id), "closed", start);
    }
    assert!(cache.held.len() <= 3);
    for id in 5..=7 {
        cache.insert(U256::from(id), "closed", start);
    }
    assert_eq!(cache.held.len(), 1);
    assert_eq!(cache.get(U256::from(7), start), Some("closed"));
}

/// A slot that holds less than the server has indexed (a layout that moved) sizes tickets too small.
#[tokio::test]
async fn tickets_are_sized_by_the_larger_of_the_node_and_the_index() {
    let directory = Arc::new(Directory::accepting(tag()));
    // The node says 2 inputs; the server has indexed 7: the cast is sized for index 7 (the window of the slack, 7 to 15, reaches four trailing ones).
    directory.indexed.lock().unwrap().1 = Some(7);
    let mut service = shared(directory, None, 0, 2);
    service.settings.index_slack = 8;
    let ticket = service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    assert_eq!(
        ticket.max_l2_gas,
        ((850_000 + 4 * 276_000) * 12 / 10).to_string()
    );
    // And the other way round: the node ahead of an index that lags (the inputs follow proven blocks).
    let directory = Arc::new(Directory::accepting(tag()));
    directory.indexed.lock().unwrap().1 = Some(0);
    let service = shared(directory, None, 0, 7);
    let ticket = service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    assert_eq!(
        ticket.max_l2_gas,
        ((850_000 + 3 * 276_000) * 12 / 10).to_string()
    );
}

/// A count slot that reads too little, or something else, suspends the issuance (503), and the server's
/// index is what shows it.
#[tokio::test]
async fn a_count_slot_that_disagrees_with_the_index_suspends_the_issuance() {
    let service_with = |census: u32, inputs: u32, indexed: (Option<u32>, Option<u32>)| {
        let directory = Arc::new(Directory {
            terms: Some(terms()),
            ..Directory::accepting(tag())
        });
        *directory.indexed.lock().unwrap() = indexed;
        let mut service = shared(
            directory,
            Some(gate(Verdict::Valid, policy())),
            census,
            inputs,
        );
        service.settings.index_slack = 8;
        service
    };
    let at = FIXTURE_DATE + 100;
    // Inputs: the storage reads 0 where the server has indexed 100 (the slot moved).
    let service = service_with(0, 0, (None, Some(100)));
    let refused = failure(
        service
            .issue_at(at, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(refused.starts_with("503:"), "{refused}");
    // Within the slack it is the same tree, and the larger count is used.
    let service = service_with(0, 0, (None, Some(5)));
    service
        .issue_at(at, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
    // Census: either way beyond the slack is a disagreement; within it, the larger count.
    for (raw, indexed) in [(0, 100), (100, 0)] {
        let service = service_with(raw, 0, (Some(indexed), None));
        let refused = failure(
            service
                .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
                .await,
        );
        assert!(refused.starts_with("503:"), "{raw} {indexed}: {refused}");
    }
    let service = service_with(3, 0, (Some(4), None));
    service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();

    // The startup check finds the same, on a round that has leaves.
    let mismatch = service_with(0, 0, (Some(50), Some(50)));
    assert!(mismatch.check_slots(U256::from(ROUND)).await.is_err());
    let matching = service_with(50, 50, (Some(50), Some(50)));
    assert_eq!(
        matching.check_slots(U256::from(ROUND)).await,
        Ok(Verified {
            census: true,
            inputs: true
        })
    );
    // A round with nothing in it gives nothing to compare.
    let empty = service_with(0, 0, (Some(0), Some(0)));
    assert_eq!(
        empty.check_slots(U256::from(ROUND)).await,
        Ok(Verified::default())
    );
    // The operator's round is demanded to have leaves; a mismatch refuses the start.
    let mut named = service_with(0, 0, (Some(50), Some(50)));
    named.settings.selfcheck = Some(U256::from(ROUND));
    assert!(named.require_slots_match().await.is_err());
    named = service_with(50, 50, (Some(50), Some(50)));
    named.settings.selfcheck = Some(U256::from(ROUND));
    named.require_slots_match().await.unwrap();
    named = service_with(0, 0, (Some(0), Some(0)));
    named.settings.selfcheck = Some(U256::from(ROUND));
    assert!(named.require_slots_match().await.is_err());
    // Without a named round there is nothing to demand.
    service_with(0, 0, (None, None))
        .require_slots_match()
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_self_check_suspends_the_issuance_when_the_slots_do_not_match() {
    let directory = Arc::new(Directory::accepting(tag()));
    *directory.indexed.lock().unwrap() = (Some(40), Some(40));
    // The node reads nothing where the server has indexed forty leaves of each tree.
    let service = Arc::new(shared(directory, None, 0, 0));
    service
        .clone()
        .run_self_check(vec![ROUND.to_string()])
        .await;
    assert!(service.degraded.load(Ordering::Relaxed));
    let refused = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(
        refused.starts_with("503:") && refused.contains("suspended"),
        "{refused}"
    );
    // The same round, read right, leaves the issuance on.
    let directory = Arc::new(Directory::accepting(tag()));
    *directory.indexed.lock().unwrap() = (Some(40), Some(40));
    let service = Arc::new(shared(directory, None, 40, 40));
    service
        .clone()
        .run_self_check(vec![ROUND.to_string()])
        .await;
    assert!(!service.degraded.load(Ordering::Relaxed));
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
}

/// A second ticket is for a transaction that did not happen.
#[tokio::test]
async fn a_cast_ticket_that_was_used_is_not_issued_again() {
    let directory = Arc::new(Directory::accepting(tag()));
    let (service, node) = built(directory, None, 0, 0);
    let body = cast_body(tag(), &account());
    let first = service.issue_at(NOW, CALLER, &body).await.unwrap();
    let expiry: u64 = first.expires_at.parse().unwrap();

    // Expired and not used: another.
    let second = service.issue_at(expiry + 1, CALLER, &body).await.unwrap();
    // The second is used: its nullifier is in the tree.
    let spent = ticket::spent_ticket_nullifier(
        service.settings.fpc,
        U256::from_str_radix(&second.ticket_id, 10).unwrap(),
    );
    node.nullifiers.lock().unwrap().insert(spent);
    let later: u64 = second.expires_at.parse::<u64>().unwrap() + 1;
    let refused = failure(service.issue_at(later, CALLER, &body).await);
    assert!(
        refused.starts_with("403:") && refused.contains("was used"),
        "{refused}"
    );
    // What the server kept of a ticket is a nullifier, not its id, and the first ticket's is not the second's.
    let last = service
        .ledger
        .last(U256::from(ROUND), Credential::Pass(tag()))
        .unwrap()
        .unwrap();
    assert_eq!(last.nullifier, spent);
    assert_ne!(
        last.nullifier,
        ticket::spent_ticket_nullifier(
            service.settings.fpc,
            U256::from_str_radix(&first.ticket_id, 10).unwrap()
        )
    );
}

/// A registration whose ticket was spent but that did not register (it was included and reverted) gets
/// its second ticket; a document that did register gets none.
#[tokio::test]
async fn a_registration_is_not_ticketed_again_once_its_document_is_on_chain() {
    let at = FIXTURE_DATE + 100;
    let ticketed = || {
        let directory = Arc::new(Directory {
            terms: Some(terms()),
            ..Directory::accepting(tag())
        });
        built(directory, Some(gate(Verdict::Valid, policy())), 0, 0)
    };
    // The ticket was used and the registration reverted: only the ticket's nullifier is on chain, and
    // the document still has to register.
    let (service, node) = ticketed();
    let first = service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    node.nullifiers
        .lock()
        .unwrap()
        .insert(ticket::spent_ticket_nullifier(
            service.settings.fpc,
            U256::from_str_radix(&first.ticket_id, 10).unwrap(),
        ));
    let later = first.expires_at.parse::<u64>().unwrap() + 1;
    service
        .issue_at(later, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();

    // The document registered, with another ticket or none of ours: the contract would refuse it.
    let (service, node) = ticketed();
    let first = service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    node.nullifiers
        .lock()
        .unwrap()
        .insert(passport::registration_nullifier(
            CRISP,
            fixture().scoped_nullifier(),
        ));
    let later = first.expires_at.parse::<u64>().unwrap() + 1;
    let refused = failure(
        service
            .issue_at(later, CALLER, &register_body(FIXTURE_ACCOUNT))
            .await,
    );
    assert!(
        refused.starts_with("403:") && refused.contains("registered"),
        "{refused}"
    );

    // Neither on chain: the second ticket is issued.
    let (service, _) = ticketed();
    let first = service
        .issue_at(at, CALLER, &register_body(FIXTURE_ACCOUNT))
        .await
        .unwrap();
    service
        .issue_at(
            first.expires_at.parse::<u64>().unwrap() + 1,
            CALLER,
            &register_body(FIXTURE_ACCOUNT),
        )
        .await
        .unwrap();
}

/// A ticket is spendable until a block is stamped past its expiry, and a block's stamp is not the wall clock: "expired"
/// by the server's clock is not enough to issue another, and the absence of its nullifier means nothing
/// until the chain's clock has passed it too.
#[tokio::test]
async fn a_second_ticket_waits_for_the_chains_clock_to_pass_the_first_ones_expiry() {
    let body = cast_body(tag(), &account());
    let (service, node) = built(Arc::new(Directory::accepting(tag())), None, 0, 0);
    let first = service.issue_at(NOW, CALLER, &body).await.unwrap();
    let expiry: u64 = first.expires_at.parse().unwrap();

    // The server's clock is past the expiry, the chain's newest block is not: the ticket may still land.
    *node.timestamp.lock().unwrap() = Some(expiry - 5);
    let early = failure(service.issue_at(expiry + 30, CALLER, &body).await);
    assert!(
        early.starts_with("429:") && early.contains("still valid"),
        "{early}"
    );
    // At the expiry exactly it is still spendable (the block may be stamped at it).
    *node.timestamp.lock().unwrap() = Some(expiry);
    assert!(failure(service.issue_at(expiry + 30, CALLER, &body).await).starts_with("429:"));
    // A block stamped past it settles that the ticket cannot be used any more.
    *node.timestamp.lock().unwrap() = Some(expiry + 1);
    service.issue_at(expiry + 30, CALLER, &body).await.unwrap();

    // A node that cannot tell its clock stops a re-issue (503) and nothing else: a first ticket needs no clock.
    let (service, node) = built(Arc::new(Directory::accepting(tag())), None, 0, 0);
    *node.failing_clock.lock().unwrap() = true;
    let first = service.issue_at(NOW, CALLER, &body).await.unwrap();
    let down = failure(
        service
            .issue_at(first.expires_at.parse::<u64>().unwrap() + 30, CALLER, &body)
            .await,
    );
    assert!(down.starts_with("503:"), "{down}");
}

/// A read that fails says nothing about the slots: it is retried, and it never suspends the issuance.
#[tokio::test(start_paused = true)]
async fn a_failed_read_is_not_a_disagreement() {
    let build = |failures: usize| {
        let directory = Arc::new(Directory::accepting(tag()));
        *directory.indexed.lock().unwrap() = (Some(40), Some(40));
        directory.failing_reads.store(failures, Ordering::Relaxed);
        Arc::new(shared(directory, None, 40, 40))
    };
    let service = build(1);
    // One failed read is `Unread`, not a mismatch.
    let first = service.check_slots(U256::from(ROUND)).await;
    assert!(matches!(first, Err(SlotCheck::Unread(_))), "{first:?}");
    assert_eq!(
        service.check_slots(U256::from(ROUND)).await,
        Ok(Verified {
            census: true,
            inputs: true
        })
    );

    // The self-check retries after failed reads and then verifies, with the issuance on throughout.
    let service = build(3);
    service
        .clone()
        .run_self_check(vec![ROUND.to_string()])
        .await;
    assert!(!service.degraded.load(Ordering::Relaxed));
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();

    // Reads that never work leave it unverified and the issuance on: no restart is needed after the node comes back.
    let service = build(usize::MAX);
    service
        .clone()
        .run_self_check(vec![ROUND.to_string()])
        .await;
    assert!(!service.degraded.load(Ordering::Relaxed));

    // A start with a named round that cannot be read is refused, with a message about the read.
    let mut named = build(usize::MAX);
    Arc::get_mut(&mut named).unwrap().settings.selfcheck = Some(U256::from(ROUND));
    let refusal = named.require_slots_match().await.unwrap_err().to_string();
    assert!(
        refusal.contains("could not be read") && !refusal.contains("do not match"),
        "{refusal}"
    );
}

/// A tree whose counts are within the slack verifies nothing: a slot that reads 0 passes it.
#[tokio::test]
async fn only_a_tree_with_more_leaves_than_the_slack_verifies_the_slots() {
    let with = |raw: u32, indexed: u32| {
        let directory = Arc::new(Directory::accepting(tag()));
        *directory.indexed.lock().unwrap() = (Some(indexed), Some(indexed));
        let mut service = shared(directory, None, raw, raw);
        service.settings.index_slack = 8;
        service
    };
    let round = U256::from(ROUND);
    // 5 leaves against a slot that reads nothing: no disagreement within the slack, and no evidence either.
    assert_eq!(with(0, 5).check_slots(round).await, Ok(Verified::default()));
    assert_eq!(with(5, 5).check_slots(round).await, Ok(Verified::default()));
    assert_eq!(with(8, 8).check_slots(round).await, Ok(Verified::default()));
    // More than the slack on both sides, agreeing: verified.
    assert_eq!(
        with(9, 9).check_slots(round).await,
        Ok(Verified {
            census: true,
            inputs: true
        })
    );
    assert_eq!(
        with(20, 12).check_slots(round).await,
        Ok(Verified {
            census: true,
            inputs: true
        })
    );
    // A slot that reads 0 on a round that has 50 is caught.
    assert!(matches!(
        with(0, 50).check_slots(round).await,
        Err(SlotCheck::Disagree(_))
    ));

    // The start names a round and demands the evidence.
    let mut small = with(5, 5);
    small.settings.selfcheck = Some(round);
    let refusal = small.require_slots_match().await.unwrap_err().to_string();
    assert!(refusal.contains("name a round with more"), "{refusal}");
    let mut enough = with(30, 30);
    enough.settings.selfcheck = Some(round);
    enough.require_slots_match().await.unwrap();
}

#[test]
fn the_slack_has_a_floor() {
    for slack in [0, 7] {
        let refusal = refused(serde_json::json!({ "fee_index_slack": slack }));
        assert!(refusal.contains("FEE_INDEX_SLACK"), "{refusal}");
    }
    assert!(
        FeeSettings::from_config(&config(serde_json::json!({ "fee_index_slack": 8 })))
            .unwrap()
            .is_some()
    );
    // The round named for the startup check is a decimal id.
    assert!(
        refused(serde_json::json!({ "fee_selfcheck_e3_id": "five" }))
            .contains("FEE_SELFCHECK_E3_ID")
    );
    let named =
        FeeSettings::from_config(&config(serde_json::json!({ "fee_selfcheck_e3_id": "5" })))
            .unwrap()
            .unwrap();
    assert_eq!(named.selfcheck, Some(U256::from(5)));
}

/// Each tree verifies its own slot, by its own counts: a census that verifies says nothing of the inputs.
#[tokio::test]
async fn each_tree_is_verified_by_its_own_counts() {
    let with = |census: (u32, u32), inputs: (u32, u32)| {
        let directory = Arc::new(Directory::accepting(tag()));
        *directory.indexed.lock().unwrap() = (Some(census.1), Some(inputs.1));
        let mut service = shared(directory, None, census.0, inputs.0);
        service.settings.index_slack = 8;
        (service, directory_round())
    };
    fn directory_round() -> U256 {
        U256::from(ROUND)
    }
    let verified = |census, inputs| Verified { census, inputs };

    // A census with leaves verifies its slot; the inputs are too few to verify theirs.
    let (service, round) = with((30, 30), (3, 3));
    assert_eq!(service.check_slots(round).await, Ok(verified(true, false)));
    // The other way round.
    let (service, round) = with((2, 2), (30, 28));
    assert_eq!(service.check_slots(round).await, Ok(verified(false, true)));
    // Both large: both verified.
    let (service, round) = with((30, 30), (30, 30));
    assert_eq!(service.check_slots(round).await, Ok(verified(true, true)));
    // The census verifies, and the inputs slot reads 0 where five leaves are indexed: within the slack, so
    // nothing disproves it, and nothing proves it either: the inputs are reported unverified.
    let (service, round) = with((30, 30), (0, 5));
    assert_eq!(service.check_slots(round).await, Ok(verified(true, false)));

    // Both large, one slot wrong: a failure whichever it is. (An inputs index that lags the node is not one:
    // it follows proven blocks.)
    for (census, inputs) in [
        ((30, 30), (0, 50)),
        ((0, 50), (30, 30)),
        ((50, 0), (30, 30)),
    ] {
        let (service, round) = with(census, inputs);
        assert!(
            matches!(
                service.check_slots(round).await,
                Err(SlotCheck::Disagree(_))
            ),
            "{census:?} {inputs:?}"
        );
    }
    // A wrong slot of a small tree is caught as soon as the other count is past the slack.
    let (service, round) = with((30, 30), (0, 9));
    assert!(matches!(
        service.check_slots(round).await,
        Err(SlotCheck::Disagree(_))
    ));

    // The start: one verified tree is enough to start, none is not, and a wrong one refuses it.
    let named = |census, inputs| {
        let (mut service, round) = with(census, inputs);
        service.settings.selfcheck = Some(round);
        service
    };
    named((30, 30), (3, 3)).require_slots_match().await.unwrap();
    named((30, 30), (30, 30))
        .require_slots_match()
        .await
        .unwrap();
    assert!(named((3, 3), (3, 3)).require_slots_match().await.is_err());
    let wrong = named((30, 30), (0, 50))
        .require_slots_match()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        wrong.contains("do not match") && wrong.contains("Inputs"),
        "{wrong}"
    );
}

/// The background check ends when both trees are verified, keeps looking while one is not, and never
/// suspends the issuance for a tree it merely could not verify.
#[tokio::test(start_paused = true)]
async fn the_self_check_looks_on_for_a_tree_it_could_not_verify() {
    let run = |census: u32, inputs: u32| async move {
        let directory = Arc::new(Directory::accepting(tag()));
        *directory.indexed.lock().unwrap() = (Some(census), Some(inputs));
        let mut service = shared(directory, None, census, inputs);
        service.settings.index_slack = 8;
        let service = Arc::new(service);
        let started = tokio::time::Instant::now();
        service
            .clone()
            .run_self_check(vec![ROUND.to_string()])
            .await;
        (service, started.elapsed())
    };
    // Both verified at once: done without waiting.
    let (service, took) = run(30, 30).await;
    assert!(took < Duration::from_secs(1) && !service.degraded.load(Ordering::Relaxed));
    // The inputs too few: it tries for the twenty minutes (40 passes of 30 s), then gives up, issuance on.
    let (service, took) = run(30, 3).await;
    assert!(took >= Duration::from_secs(39 * 30), "{took:?}");
    assert!(!service.degraded.load(Ordering::Relaxed));
    service
        .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
        .await
        .unwrap();
}

/// The background check suspends the issuance only when two passes in a row see a disagreement: a burst
/// that one pass catches (the census cache, the chain moving) must not latch it.
#[tokio::test(start_paused = true)]
async fn the_self_check_latches_only_on_two_disagreements_in_a_row() {
    use Pass::{Agree, Disagree, Unread};
    // The node says 40 leaves in the census and 3 in the inputs. A pass that `Agree`s finds the server's
    // index at 40 and 3, which verifies the census and leaves the inputs (below the slack of 8) unverifiable,
    // so an agreeing pass does not end the check and every step of the script runs; `Disagree` finds the
    // census index at 0. With both trees large the first agreeing pass would end the check and the steps
    // after it would never be seen.
    let run = |script: Vec<Pass>| async move {
        let directory = Arc::new(Directory::accepting(tag()));
        *directory.indexed.lock().unwrap() = (Some(40), Some(3));
        directory.passes.lock().unwrap().extend(script);
        let mut service = shared(directory, None, 40, 3);
        service.settings.index_slack = 8;
        let service = Arc::new(service);
        service
            .clone()
            .run_self_check(vec![ROUND.to_string()])
            .await;
        service.degraded.load(Ordering::Relaxed)
    };
    // One disagreement, then agreement: not latched.
    assert!(!run(vec![Disagree, Agree]).await);
    // Two in a row: latched.
    assert!(run(vec![Disagree, Disagree]).await);
    // An agreeing pass between two disagreements resets the streak.
    assert!(!run(vec![Disagree, Agree, Disagree, Agree]).await);
    // Disagreement, unread, disagreement: the unread pass learned nothing, so the two disagreements are
    // consecutive, and latch.
    assert!(run(vec![Disagree, Unread, Disagree]).await);
    // An unread pass does not reset the streak either way: disagreement, unread, agreement, disagreement.
    assert!(!run(vec![Disagree, Unread, Agree, Disagree, Agree]).await);
    // An unread pass alone never latches.
    assert!(!run(vec![Unread, Unread, Agree]).await);
    // A disagreement on the very first pass is only a warning while the next pass agrees; with nothing
    // else to learn, a persistent one latches on the second.
    assert!(run(vec![Disagree, Disagree, Agree]).await);

    // The per-request check is unchanged: a ticket whose own round disagrees is a 503 at once, with
    // nothing latched.
    let directory = Arc::new(Directory::accepting(tag()));
    *directory.indexed.lock().unwrap() = (None, Some(50));
    let mut service = shared(directory, None, 0, 0);
    service.settings.index_slack = 8;
    let refused = failure(
        service
            .issue_at(NOW, CALLER, &cast_body(tag(), &account()))
            .await,
    );
    assert!(refused.starts_with("503:"), "{refused}");
    assert!(!service.degraded.load(Ordering::Relaxed));
}
