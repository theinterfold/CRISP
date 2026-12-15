// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The issuer of fee tickets for `CrispFpc`, the Aztec fee payer that sponsors the transactions of a
//! CRISP round (`extensions/aztec/contracts/crisp_fpc`).
//!
//! A ticket is a single-use voucher signed by this server's `FEE_TICKET_KEY` for one account and
//! for exact gas limits; the contract pays for whatever transaction that account sends with it, at
//! those limits. So tickets are money, and the issuer gives them only against something that costs
//! more than asking: a credential that CRISP already makes scarce.
//!
//! - **cast** (a vote, a re-vote or a mask): the tag of a staging pass this server accepted for the
//!   round. A pass proves, anonymously, that its sender holds the key of some registered slot, and
//!   a slot has a few passes a round. A tag gets one ticket, and another only once the last one has
//!   expired and while the input it staged is not committed.
//! - **register**: the ZKPassport proof that the registration will carry, checked as the contract
//!   checks it (`passport`). A document gets one ticket a round, and one more after it expired.
//!
//! The limits a ticket signs are those of its action (`gas`), sized from how full the round's tree
//! is, which the issuer reads from the Aztec node (`chain`); a ticket costs at most
//! `limits × the policy's fee caps`, which is what the budgets count. Besides the credential's own
//! limit, every round and every UTC day has a hard budget (`ledger`), and a share of each round's is
//! kept for registrations and first ballots, so that masks cannot spend it. There is no budget that
//! a caller without a credential can use up.
//!
//! **Privacy.** The server logs no account, caller address, ticket id, tag or proof for these routes:
//! the access log names only the route template (`access_log`), the handlers log nothing per request,
//! and the ledger stores counts under credentials, never the ticket ids it signed, so the issuer cannot
//! compute the nullifiers its tickets spend. The caller's address is held in memory for the rate window
//! and nowhere else. The credential reaches the server anyway (it is the point), and with it comes a
//! trust assumption that `server/Readme.md` states: whoever operates the server, or its reverse
//! proxy, can join the addresses of registration-ticket and staging requests.

mod chain;
mod gas;
mod ledger;
mod passport;
mod poseidon2;
mod registry;
mod ticket;

pub use ledger::FeeLedger;
pub use passport::RoundRules;

use crate::config::Config;
use crate::server::{
    app_data::AppData, data_availability::AvailabilityService, indexer, models::e3_id_to_u256,
    rate_limit::RateLimiter,
};
use alloy::{
    primitives::{uint, B256, U256},
    signers::local::PrivateKeySigner,
};
use async_trait::async_trait;
use chain::{ChainView, Policy, Tree};
use ledger::{Claim, Credential, Refusal};
use passport::{BbOuterVerifier, PassportError, PassportGate, PassportPolicy, RoundTerms};
use poseidon2::FIELD_MODULUS;
use registry::{NodeStorage, PublicStorage, ZkPassportRegistry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use ticket::{rounded_expiry, TicketSigner};

/// The registry of ZKPassport on the Aztec testnet (`verify.nr`'s `TESTNET_REGISTRY_ADDRESS`) and
/// on mainnet (`MAINNET_REGISTRY_ADDRESS`), by rollup version.
const TESTNET: (u64, u64) = (11_155_111, 679_261_766);
const TESTNET_REGISTRY: U256 =
    uint!(0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30_U256);
const MAINNET: (u64, u64) = (1, 2_070_860_440);
const MAINNET_REGISTRY: U256 =
    uint!(0x1478d06759c62f151751aa08e2ce8950dd49e9891c40b9a93774a4686000e8fc_U256);

/// Ticket requests one caller may make per minute (a registration counts three: it verifies a
/// proof). There is no limit on all callers together: a limit that a caller without a credential
/// could use up would stop every voter.
const PER_CALLER_PER_MINUTE: usize = 30;
const REGISTER_COST: usize = 3;
/// The longest a ticket may live: `sponsor` also caps a transaction's lifetime.
const MAX_TTL_SECONDS: u64 = 21_600;
/// Room for the rounding of the expiry down by up to ten minutes, and for the time to prove.
const MIN_TTL_SECONDS: u64 = 900;
/// How long a refusal of a round (unknown, or its window closed) is remembered, so that made-up
/// round ids do not each cost the node and Interfold a read.
const NEGATIVE_ROUND_TTL: Duration = Duration::from_secs(60);
/// The most refusals remembered. Past it the memory is cleared: an attacker cannot grow it.
const NEGATIVE_ROUND_CAPACITY: usize = 4_096;
const WEI_PER_FJ: u128 = 1_000_000_000_000_000_000;

/// A hostname's ZKPassport hash (`scope_hash` of the SDK): SHA-256 truncated to 31 bytes.
fn sha256_to_field(bytes: &[u8]) -> U256 {
    U256::from_be_slice(&Sha256::digest(bytes)) >> 8
}

/// The key of a caller's rate window and verification queue: an IPv4 address as it is, an IPv6 one
/// by its /64, which is what one subscriber is handed (and what an attacker with an allocation has
/// many addresses of). An IPv4-mapped IPv6 address is the IPv4 one. Anything that does not parse
/// (a forwarded name, `unknown`) is its own bucket.
fn rate_bucket(caller: &str) -> String {
    let address = caller
        .parse::<std::net::SocketAddr>()
        .map(|socket| socket.ip())
        .or_else(|_| caller.trim_matches(['[', ']']).parse::<IpAddr>());
    match address {
        Ok(IpAddr::V4(address)) => address.to_string(),
        Ok(IpAddr::V6(address)) => match address.to_ipv4_mapped() {
            Some(mapped) => mapped.to_string(),
            None => {
                let octets = address.octets();
                format!(
                    "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/64",
                    octets[0],
                    octets[1],
                    octets[2],
                    octets[3],
                    octets[4],
                    octets[5],
                    octets[6],
                    octets[7]
                )
            }
        },
        Err(_) => caller.to_owned(),
    }
}

/// A Fee Juice amount written as a decimal number of whole units (`12`, `0.5`), in wei.
fn parse_fj(value: &str, name: &str) -> anyhow::Result<u128> {
    let value = value.trim();
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    anyhow::ensure!(
        !whole.is_empty()
            && fraction.len() <= 18
            && whole
                .bytes()
                .chain(fraction.bytes())
                .all(|byte| byte.is_ascii_digit()),
        "{name} must be an amount of Fee Juice, such as 300 or 12.5"
    );
    let units: u128 = whole.parse()?;
    let fraction: u128 = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<18}").parse()?
    };
    units
        .checked_mul(WEI_PER_FJ)
        .and_then(|wei| wei.checked_add(fraction))
        .ok_or_else(|| anyhow::anyhow!("{name} is too large"))
}

/// What the issuer is configured with.
#[derive(Clone, Copy, Debug)]
pub struct FeeSettings {
    /// The `CrispFpc` that pays.
    pub fpc: U256,
    pub l1_chain_id: u64,
    pub rollup_version: u64,
    pub ttl_seconds: u64,
    /// Budgets, in wei of Fee Juice.
    pub round_budget: u128,
    pub daily_budget: u128,
    /// The percentage of a round budget that masks and re-votes may not use.
    pub reserved_percent: u8,
    /// Tickets a pass tag or a document may have after its first, each once the last expired.
    pub reissues_per_pass: u32,
    pub reissues_per_identifier: u32,
    /// How many leaves a tree may gain between a ticket's issue and its use, which the limits cover.
    pub index_slack: u32,
    pub verify_slots: usize,
    /// Storage slots of `CrispAztec`'s `census_count` and `input_count`.
    pub count_slots: (u64, u64),
    /// Prices to count a ticket at instead of the policy's.
    pub fee_override: (Option<u128>, Option<u128>),
    /// Whether tickets go to rounds that accept mock documents (testnets only).
    pub allow_mock_documents: bool,
    /// `None`: registration tickets are off.
    pub passport: Option<PassportSettings>,
}

#[derive(Clone, Copy, Debug)]
pub struct PassportSettings {
    pub domain: U256,
    pub registry: U256,
    pub validity_seconds: u64,
}

fn field(value: &str, name: &str) -> anyhow::Result<U256> {
    let digits = value.trim().strip_prefix("0x").unwrap_or(value.trim());
    anyhow::ensure!(
        digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{name} must be 32 bytes of hex"
    );
    let parsed = U256::from_str_radix(digits, 16)?;
    anyhow::ensure!(
        parsed < FIELD_MODULUS && !parsed.is_zero(),
        "{name} must be a nonzero field element (below the BN254 scalar field modulus)"
    );
    Ok(parsed)
}

fn price(value: Option<&str>, name: &str) -> anyhow::Result<Option<u128>> {
    value
        .map(|value| {
            value
                .trim()
                .parse::<u128>()
                .ok()
                .filter(|price| *price > 0)
                .ok_or_else(|| {
                    anyhow::anyhow!("{name} must be a positive integer (wei per unit of gas)")
                })
        })
        .transpose()
}

impl FeeSettings {
    /// `None` unless `FEE_TICKET_KEY` is set: a server without it answers 503 on the routes.
    /// With it, everything else a ticket depends on must be set, or the server refuses to start.
    pub fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        let Some(key) = config
            .fee_ticket_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            config.is_aztec(),
            "FEE_TICKET_KEY needs PROGRAM_KIND=aztec or aztec-votes: the issuer serves Aztec rounds"
        );
        let ticket_signer: PrivateKeySigner = key
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("FEE_TICKET_KEY is not a secp256k1 secret key"))?;
        let attestation_signer: PrivateKeySigner = config
            .private_key
            .parse()
            .map_err(|_| anyhow::anyhow!("PRIVATE_KEY is not a secp256k1 secret key"))?;
        anyhow::ensure!(
            ticket_signer.address() != attestation_signer.address(),
            "FEE_TICKET_KEY must not be the PRIVATE_KEY that signs input attestations"
        );
        let required = |value: Option<u64>, name: &str| {
            value.ok_or_else(|| anyhow::anyhow!("{name} is required with FEE_TICKET_KEY"))
        };
        let budget = |value: Option<&str>, name: &str| {
            parse_fj(
                value.ok_or_else(|| anyhow::anyhow!("{name} is required with FEE_TICKET_KEY"))?,
                name,
            )
        };
        let fpc = field(
            config.fee_fpc_address.as_deref().ok_or_else(|| {
                anyhow::anyhow!("FEE_FPC_ADDRESS is required with FEE_TICKET_KEY")
            })?,
            "FEE_FPC_ADDRESS",
        )?;
        let l1_chain_id = required(config.fee_l1_chain_id, "FEE_L1_CHAIN_ID")?;
        let rollup_version = required(config.fee_rollup_version, "FEE_ROLLUP_VERSION")?;
        let round_budget = budget(config.fee_round_budget_fj.as_deref(), "FEE_ROUND_BUDGET_FJ")?;
        let daily_budget = budget(config.fee_daily_budget_fj.as_deref(), "FEE_DAILY_BUDGET_FJ")?;
        anyhow::ensure!(
            round_budget > 0 && daily_budget > 0,
            "FEE_ROUND_BUDGET_FJ and FEE_DAILY_BUDGET_FJ must be greater than zero"
        );
        anyhow::ensure!(
            (1..=90).contains(&config.fee_reserved_share_percent),
            "FEE_RESERVED_SHARE_PERCENT must be between 1 and 90"
        );
        anyhow::ensure!(
            (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&config.fee_ticket_ttl_seconds),
            "FEE_TICKET_TTL_SECONDS must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}: \
             the expiry is rounded down by up to ten minutes and must leave time to prove"
        );
        anyhow::ensure!(
            config.fee_verify_slots > 0 && config.fee_verify_slots <= 64,
            "FEE_VERIFY_SLOTS must be between 1 and 64"
        );
        anyhow::ensure!(
            !(config.fee_allow_mock_documents && l1_chain_id == 1),
            "FEE_ALLOW_MOCK_DOCUMENTS must stay false on mainnet (FEE_L1_CHAIN_ID=1): a mock document is free to mint"
        );
        let fee_override = (
            price(
                config.fee_max_fee_per_l2_gas.as_deref(),
                "FEE_MAX_FEE_PER_L2_GAS",
            )?,
            price(
                config.fee_max_fee_per_da_gas.as_deref(),
                "FEE_MAX_FEE_PER_DA_GAS",
            )?,
        );

        let passport = match config
            .fee_zkpassport_domain
            .as_deref()
            .map(str::trim)
            .filter(|domain| !domain.is_empty())
        {
            None => None,
            Some(domain) => {
                anyhow::ensure!(
                    config.program_kind == crate::config::ProgramKind::Aztec,
                    "FEE_ZKPASSPORT_DOMAIN needs PROGRAM_KIND=aztec: only that program registers with a ZKPassport proof"
                );
                anyhow::ensure!(
                    rollup_version <= u64::from(u32::MAX),
                    "FEE_ROLLUP_VERSION must fit in 4 bytes: it is the chain id of the ZKPassport bind"
                );
                let domain = if let Some(hash) = domain.strip_prefix("0x") {
                    field(hash, "FEE_ZKPASSPORT_DOMAIN")?
                } else {
                    anyhow::ensure!(
                        domain.is_ascii()
                            && !domain.bytes().any(|byte| b"\t\n\r #/:?".contains(&byte)),
                        "FEE_ZKPASSPORT_DOMAIN must be a hostname such as example.com, or the 0x hash the contract holds"
                    );
                    sha256_to_field(domain.to_ascii_lowercase().as_bytes())
                };
                let registry = match config.fee_zkpassport_registry.as_deref() {
                    Some(address) => field(address, "FEE_ZKPASSPORT_REGISTRY")?,
                    None if (l1_chain_id, rollup_version) == TESTNET => TESTNET_REGISTRY,
                    None if (l1_chain_id, rollup_version) == MAINNET => MAINNET_REGISTRY,
                    None => anyhow::bail!(
                        "FEE_ZKPASSPORT_REGISTRY is required: this network has no default ZKPassport registry"
                    ),
                };
                anyhow::ensure!(
                    config.fee_zkpassport_validity_seconds > 0,
                    "FEE_ZKPASSPORT_VALIDITY_SECONDS must be greater than zero"
                );
                Some(PassportSettings {
                    domain,
                    registry,
                    validity_seconds: config.fee_zkpassport_validity_seconds,
                })
            }
        };
        Ok(Some(Self {
            fpc,
            l1_chain_id,
            rollup_version,
            ttl_seconds: config.fee_ticket_ttl_seconds,
            round_budget,
            daily_budget,
            reserved_percent: config.fee_reserved_share_percent,
            reissues_per_pass: config.fee_reissues_per_pass,
            reissues_per_identifier: config.fee_reissues_per_identifier,
            index_slack: config.fee_index_slack,
            verify_slots: config.fee_verify_slots,
            count_slots: (config.fee_census_count_slot, config.fee_input_count_slot),
            fee_override,
            allow_mock_documents: config.fee_allow_mock_documents,
            passport,
        }))
    }

    /// The cost of a ticket at the policy's ceiling, which both budgets must cover: a budget below it
    /// could never issue the dearest ticket the fee payer admits, and the server refuses to start.
    fn ensure_budgets_cover(&self, policy: &Policy) -> anyhow::Result<u128> {
        let maximal = policy.cost(policy.max_l2_gas, policy.max_da_gas);
        anyhow::ensure!(
            self.round_budget >= maximal && self.daily_budget >= maximal,
            "FEE_ROUND_BUDGET_FJ and FEE_DAILY_BUDGET_FJ cannot cover one ticket at the policy's ceiling \
             ({} L2 gas and {} DA gas at {} and {} wei per unit: {} wei, {} Fee Juice)",
            policy.max_l2_gas,
            policy.max_da_gas,
            policy.max_fee_per_l2_gas,
            policy.max_fee_per_da_gas,
            maximal,
            maximal as f64 / WEI_PER_FJ as f64
        );
        Ok(maximal)
    }

    /// Whether a ticket may go to a round that accepts mock documents: only where the operator allows
    /// it, and never on Ethereum mainnet (the startup check refuses the setting there too).
    fn serves_mock_rounds(&self) -> bool {
        self.allow_mock_documents && self.l1_chain_id != 1
    }

    /// The part of the round budget that masks and re-votes may not use.
    fn ordinary_round_budget(&self) -> u128 {
        self.round_budget - self.round_budget / 100 * u128::from(self.reserved_percent)
    }
}

/// The body of `POST /voting/remote-input/fee-ticket`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketBody {
    pub kind: String,
    pub e3_id: String,
    /// The account that will send the transaction, 32 bytes of hex.
    pub account: String,
    /// `cast`: the tag of an accepted staging pass.
    #[serde(default)]
    pub tag: Option<String>,
    /// `register`: the registration proof capsule, hex.
    #[serde(default)]
    pub proof: Option<String>,
}

/// A ticket as the route answers it. The transaction must declare exactly these gas limits.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketResponse {
    pub ticket_id: String,
    pub expires_at: String,
    pub max_l2_gas: String,
    pub max_da_gas: String,
    pub signature: String,
}

/// What `GET /voting/remote-input/fee-ticket/config` answers.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FeeConfigResponse {
    pub fpc: String,
    pub chain_id: u64,
    pub rollup_version: u64,
}

/// Why no ticket was issued, with the status that tells the caller what to do about it.
#[derive(Debug)]
pub enum FeeError {
    /// 400: the request is not well formed.
    BadRequest(String),
    /// 403: the credential is refused.
    Refused(String),
    /// 429: a limit or a budget is spent.
    Limited(String),
    /// 503: no fee configuration, or something the issuer depends on is down.
    Unavailable(String),
}

impl FeeError {
    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(message)
            | Self::Refused(message)
            | Self::Limited(message)
            | Self::Unavailable(message) => message,
        }
    }
}

/// A round that takes inputs now.
#[derive(Clone, Copy, Debug)]
pub struct OpenRound {
    pub input_end: u64,
    /// What a registration proof is held to. `None` for a program that registers without one.
    pub terms: Option<RoundTerms>,
    /// Whether the round accepts mock documents: anyone can then register for free.
    pub allow_mock_documents: bool,
}

pub enum RoundRefusal {
    /// The round is unknown, of another program, or its window has closed.
    Closed(&'static str),
    Unavailable(eyre::Report),
}

/// What the server holds of an accepted staging pass.
#[derive(Clone, Copy, Debug)]
pub struct TagFacts {
    /// The staged input is the first of its slot: a first ballot, not a mask or a re-vote.
    pub first_ballot: bool,
    /// The remote chain accepted the input the pass staged: no ticket is needed.
    pub committed: bool,
}

/// What the issuer asks of the server's round and staging state.
#[async_trait]
pub trait RoundDirectory: Send + Sync {
    async fn open_round(&self, e3_id: U256) -> Result<OpenRound, RoundRefusal>;
    /// The staging pass with `tag` in the round, `None` if the server accepted no such pass.
    async fn staging_tag(&self, e3_id: U256, tag: B256) -> eyre::Result<Option<TagFacts>>;
}

/// The directory of this server: its availability service reads the rounds from Interfold and keeps
/// the staging tags, and its store knows which slots have a committed input.
pub struct ServerRounds {
    availability: Arc<AvailabilityService>,
    store: AppData,
    /// Whether this server is `PROGRAM_KIND=aztec-votes`, whose rounds have no registration proof.
    votes: bool,
    /// Rounds do not change once requested: one read of Interfold serves every ticket, and the
    /// closing of the window.
    rounds: Mutex<HashMap<U256, OpenRound>>,
    /// Refusals of rounds, for a minute: made-up round ids must not each reach Interfold.
    refused: Mutex<RefusalCache>,
}

/// What was recently refused of a round, and why. Bounded: past its capacity it forgets everything,
/// so a caller that names a new round each time cannot grow it, and cannot keep it useful either.
struct RefusalCache {
    held: HashMap<U256, (Instant, &'static str)>,
    ttl: Duration,
    capacity: usize,
}

impl RefusalCache {
    fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            held: HashMap::new(),
            ttl,
            capacity,
        }
    }

    fn get(&self, e3_id: U256, now: Instant) -> Option<&'static str> {
        self.held
            .get(&e3_id)
            .filter(|(at, _)| now.saturating_duration_since(*at) < self.ttl)
            .map(|(_, message)| *message)
    }

    fn insert(&mut self, e3_id: U256, message: &'static str, now: Instant) {
        if self.held.len() >= self.capacity {
            self.held.clear();
        }
        self.held.insert(e3_id, (now, message));
    }
}

impl ServerRounds {
    pub fn new(availability: Arc<AvailabilityService>, store: AppData, votes: bool) -> Self {
        Self {
            availability,
            store,
            votes,
            rounds: Mutex::default(),
            refused: Mutex::new(RefusalCache::new(
                NEGATIVE_ROUND_TTL,
                NEGATIVE_ROUND_CAPACITY,
            )),
        }
    }
}

#[async_trait]
impl RoundDirectory for ServerRounds {
    async fn open_round(&self, e3_id: U256) -> Result<OpenRound, RoundRefusal> {
        let now = wall_clock_seconds();
        if let Some(round) = self
            .rounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&e3_id)
        {
            // A round whose window has closed is answered from here, without asking Interfold.
            return if round.input_end > now {
                Ok(*round)
            } else {
                Err(RoundRefusal::Closed("The input window has closed"))
            };
        }
        if let Some(message) = self
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(e3_id, Instant::now())
        {
            return Err(RoundRefusal::Closed(message));
        }
        let facts = match self.availability.ticket_round_facts(e3_id).await {
            Ok(facts) => facts,
            Err(error) => {
                return Err(
                    match crate::server::data_availability::input_rejection_message(&error) {
                        Some(message) => {
                            self.refused
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(e3_id, message, Instant::now());
                            RoundRefusal::Closed(message)
                        }
                        None => RoundRefusal::Unavailable(eyre::eyre!("{error:#}")),
                    },
                )
            }
        };
        let (terms, allow_mock_documents) = if self.votes {
            (None, false)
        } else {
            let rules =
                indexer::round_rules(&facts.custom_params).map_err(RoundRefusal::Unavailable)?;
            (
                Some(RoundTerms {
                    scope_hash: facts.scope_hash,
                    rules,
                }),
                rules.allow_mock_documents,
            )
        };
        let round = OpenRound {
            input_end: facts.input_end,
            terms,
            allow_mock_documents,
        };
        self.rounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(e3_id, round);
        Ok(round)
    }

    async fn staging_tag(&self, e3_id: U256, tag: B256) -> eyre::Result<Option<TagFacts>> {
        let Some(state) = self
            .availability
            .staging_tag_state(e3_id, tag)
            .map_err(|error| eyre::eyre!("{error:#}"))?
        else {
            return Ok(None);
        };
        let first_ballot = match state.slot {
            Some(slot) => !self
                .store
                .e3(e3_id)
                .slot_has_activity(slot.into())
                .await
                .map_err(|error| eyre::eyre!("{error:?}"))?,
            None => false,
        };
        Ok(Some(TagFacts {
            first_ballot,
            committed: state.committed,
        }))
    }
}

fn wall_clock_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// What a request asks for, once parsed.
enum Request {
    Cast { tag: B256 },
    Register { proof: String },
}

fn parse_account(value: &str) -> Result<U256, FeeError> {
    field(value, "account").map_err(|error| FeeError::BadRequest(error.to_string()))
}

fn parse(body: &TicketBody) -> Result<(U256, U256, Request), FeeError> {
    let e3_id = e3_id_to_u256(&body.e3_id)
        .map_err(|_| FeeError::BadRequest("e3Id must be a decimal round id".to_owned()))?;
    let account = parse_account(&body.account)?;
    let request = match body.kind.as_str() {
        "cast" => {
            let tag = body.tag.as_deref().ok_or_else(|| {
                FeeError::BadRequest("a cast ticket needs the staging pass tag".to_owned())
            })?;
            let digits = tag.strip_prefix("0x").unwrap_or(tag);
            let tag = (digits.len() == 64)
                .then(|| hex::decode(digits).ok())
                .flatten()
                .map(|bytes| B256::from_slice(&bytes))
                .ok_or_else(|| FeeError::BadRequest("tag must be 32 bytes of hex".to_owned()))?;
            Request::Cast { tag }
        }
        "register" => Request::Register {
            proof: body.proof.clone().ok_or_else(|| {
                FeeError::BadRequest("a register ticket needs the ZKPassport proof".to_owned())
            })?,
        },
        _ => {
            return Err(FeeError::BadRequest(
                "kind must be cast or register".to_owned(),
            ))
        }
    };
    Ok((e3_id, account, request))
}

pub struct FeeTicketService {
    settings: FeeSettings,
    signer: TicketSigner,
    ledger: FeeLedger,
    rounds: Arc<dyn RoundDirectory>,
    chain: ChainView,
    passport: Option<PassportGate>,
    /// Caller windows, by [`rate_bucket`]. The addresses live here, in memory, for a minute.
    limiter: RateLimiter,
    /// Whether a forwarded address identifies the caller (`TRUST_PROXY_HEADERS`).
    trust_proxy_headers: bool,
    /// The budgets already reported as spent, so that a spent budget is one line, not one per request.
    reported: Mutex<HashSet<(U256, u64, Refusal)>>,
}

impl FeeTicketService {
    /// The issuer of this server, or `None` without `FEE_TICKET_KEY`. Reads the fee payer's policy
    /// from the Aztec node, and refuses to start if a budget cannot cover one ticket at its limits.
    pub async fn from_config(
        config: &Config,
        availability: Arc<AvailabilityService>,
        store: AppData,
    ) -> anyhow::Result<Option<Self>> {
        let Some(settings) = FeeSettings::from_config(config)? else {
            return Ok(None);
        };
        let signer = TicketSigner::new(
            config
                .fee_ticket_key
                .as_deref()
                .unwrap_or_default()
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("FEE_TICKET_KEY is not a secp256k1 secret key"))?,
        );
        let node = config
            .aztec_node_url
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("AZTEC_NODE_URL is required"))?;
        let storage: Arc<dyn PublicStorage> =
            Arc::new(NodeStorage::new(node).map_err(|error| anyhow::anyhow!("{error:#}"))?);
        let crisp = U256::from_be_bytes(config.aztec_contract()?.0);
        let chain = ChainView::new(
            storage.clone(),
            crisp,
            settings.fpc,
            settings.count_slots,
            settings.fee_override,
        );

        let policy = chain.policy(wall_clock_seconds()).await.map_err(|error| {
            anyhow::anyhow!(
                "the policy of the fee payer cannot be read from the Aztec node: {error:#}"
            )
        })?;
        let maximal = settings.ensure_budgets_cover(&policy)?;

        let passport = settings
            .passport
            .map(|passport| -> anyhow::Result<PassportGate> {
                Ok(PassportGate::new(
                    PassportPolicy {
                        domain: passport.domain,
                        rollup_version: settings.rollup_version,
                        validity_seconds: passport.validity_seconds,
                        allow_mock_documents: settings.serves_mock_rounds(),
                    },
                    ZkPassportRegistry::new(storage.clone(), passport.registry),
                    Arc::new(
                        BbOuterVerifier::new(
                            &config.bb_binary_path,
                            config.bb_crs_path.as_deref(),
                            settings.verify_slots,
                        )
                        .map_err(|error| anyhow::anyhow!("{error:#}"))?,
                    ),
                    settings.verify_slots,
                ))
            })
            .transpose()?;
        let ledger = availability.fee_ledger().clone();
        log::info!(
            "Fee tickets are issued for the FPC at {:#x} on chain {} (rollup {}), signer public key 0x{}; \
             policy ceiling {} L2 gas, {} DA gas, a ticket costs up to {} Fee Juice; registration tickets {}",
            settings.fpc,
            settings.l1_chain_id,
            settings.rollup_version,
            hex::encode(signer.public_key()),
            policy.max_l2_gas,
            policy.max_da_gas,
            maximal as f64 / WEI_PER_FJ as f64,
            if passport.is_some() { "on" } else { "off" },
        );
        let mut service = Self::new(
            settings,
            signer,
            ledger,
            Arc::new(ServerRounds::new(
                availability,
                store,
                config.is_aztec_votes(),
            )),
            chain,
            passport,
        );
        service.trust_proxy_headers = config.trust_proxy_headers;
        Ok(Some(service))
    }

    fn new(
        settings: FeeSettings,
        signer: TicketSigner,
        ledger: FeeLedger,
        rounds: Arc<dyn RoundDirectory>,
        chain: ChainView,
        passport: Option<PassportGate>,
    ) -> Self {
        Self {
            settings,
            signer,
            ledger,
            rounds,
            chain,
            passport,
            limiter: RateLimiter::with_limits(PER_CALLER_PER_MINUTE, usize::MAX),
            trust_proxy_headers: false,
            reported: Mutex::default(),
        }
    }

    /// Whether the caller is identified by the forwarded address (`TRUST_PROXY_HEADERS`).
    pub fn trusts_proxy_headers(&self) -> bool {
        self.trust_proxy_headers
    }

    /// The fee payer, chain and rollup this issuer signs for.
    pub fn config(&self) -> FeeConfigResponse {
        FeeConfigResponse {
            fpc: format!("{:#066x}", self.settings.fpc),
            chain_id: self.settings.l1_chain_id,
            rollup_version: self.settings.rollup_version,
        }
    }

    /// Answer one request from `caller`, who is charged to the rate window and not recorded.
    pub async fn issue(&self, caller: &str, body: &TicketBody) -> Result<TicketResponse, FeeError> {
        self.issue_at(wall_clock_seconds(), caller, body).await
    }

    async fn issue_at(
        &self,
        now: u64,
        caller: &str,
        body: &TicketBody,
    ) -> Result<TicketResponse, FeeError> {
        let (e3_id, account, request) = parse(body)?;
        let bucket = rate_bucket(caller);
        let cost = match request {
            Request::Cast { .. } => 1,
            Request::Register { .. } => REGISTER_COST,
        };
        if self.limiter.check_caller_cost(&bucket, cost).is_err() {
            return Err(FeeError::Limited(
                "Too many ticket requests from this address, slow down".to_owned(),
            ));
        }
        let round = self
            .rounds
            .open_round(e3_id)
            .await
            .map_err(|refusal| match refusal {
                RoundRefusal::Closed(message) => FeeError::Refused(message.to_owned()),
                RoundRefusal::Unavailable(error) => {
                    log::error!("Fee tickets: the round could not be read: {error:#}");
                    FeeError::Unavailable("The round cannot be read right now".to_owned())
                }
            })?;
        let round_id = e3_id & ((U256::from(1) << 96usize) - U256::from(1));

        let (credential, reissues, priority, sizing) = match request {
            Request::Cast { tag } => {
                // A round that takes mock documents has a free census: its passes prove nothing about
                // a person, so no ticket goes to it unless the operator asks for it, never on mainnet.
                if round.allow_mock_documents && !self.settings.serves_mock_rounds() {
                    return Err(FeeError::Refused(
                        "This server issues no tickets for rounds that accept mock documents"
                            .to_owned(),
                    ));
                }
                let facts = self.rounds.staging_tag(e3_id, tag).await.map_err(|error| {
                    log::error!("Fee tickets: the staging tags could not be read: {error:#}");
                    FeeError::Unavailable("The staging passes cannot be read right now".to_owned())
                })?;
                let Some(facts) = facts else {
                    return Err(FeeError::Refused(
                        "No staging pass with this tag was accepted for this round".to_owned(),
                    ));
                };
                if facts.committed {
                    return Err(FeeError::Refused(
                        "The input of this pass is already committed: it needs no ticket"
                            .to_owned(),
                    ));
                }
                let sizing = self.sizing(Tree::Inputs, round_id, now).await?;
                (
                    Credential::Pass(tag),
                    self.settings.reissues_per_pass,
                    facts.first_ballot,
                    sizing,
                )
            }
            Request::Register { proof } => {
                let Some(gate) = &self.passport else {
                    return Err(FeeError::Unavailable(
                        "This server issues no tickets for registrations".to_owned(),
                    ));
                };
                let Some(terms) = round.terms else {
                    return Err(FeeError::BadRequest(
                        "This program registers without a ZKPassport proof".to_owned(),
                    ));
                };
                // Verifying a proof costs work: do not start when what a ticket would cost is not
                // there, or when the caller's last ticket is still good.
                let sizing = self.sizing(Tree::Census, round_id, now).await?;
                let claim = self.claim(
                    e3_id,
                    Credential::Identifier(B256::ZERO),
                    0,
                    true,
                    now,
                    &sizing,
                );
                self.check_budget(&claim)?;
                let identifier = gate
                    .verify(&proof, account, terms, now, &bucket)
                    .await
                    .map_err(|error| match error {
                        PassportError::Malformed(message) => {
                            FeeError::BadRequest(message.to_owned())
                        }
                        PassportError::Refused(message) => FeeError::Refused(message.to_owned()),
                        PassportError::Busy(message) => FeeError::Limited(message.to_owned()),
                        PassportError::Unavailable(error) => {
                            log::error!("Fee tickets: a proof could not be checked: {error:#}");
                            FeeError::Unavailable(
                                "The proof cannot be checked right now".to_owned(),
                            )
                        }
                    })?;
                (
                    Credential::Identifier(identifier),
                    self.settings.reissues_per_identifier,
                    true,
                    sizing,
                )
            }
        };

        // Signed before it is counted: a ticket that fails to sign costs nothing, and one that is
        // counted always has a signature to send.
        let issued = self
            .signer
            .issue(ticket::TicketFacts {
                fpc: self.settings.fpc,
                chain_id: self.settings.l1_chain_id,
                rollup_version: self.settings.rollup_version,
                account,
                ticket_id: U256::ZERO,
                expires_at: sizing.expires_at,
                max_l2_gas: sizing.limits.l2_gas,
                max_da_gas: sizing.limits.da_gas,
            })
            .map_err(|error| {
                log::error!("Fee tickets: signing failed: {error:#}");
                FeeError::Unavailable("The ticket could not be signed".to_owned())
            })?;
        let claim = self.claim(e3_id, credential, reissues, priority, now, &sizing);
        let taken = self.ledger.take(claim).map_err(|error| {
            log::error!("Fee tickets: the ledger could not be written: {error}");
            FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
        })?;
        taken.map_err(|refusal| self.refused(refusal, e3_id, now))?;
        Ok(TicketResponse {
            ticket_id: issued.ticket_id.to_string(),
            expires_at: issued.expires_at.to_string(),
            max_l2_gas: issued.max_l2_gas.to_string(),
            max_da_gas: issued.max_da_gas.to_string(),
            signature: format!("0x{}", hex::encode(issued.signature)),
        })
    }

    /// The limits of an action that adds to `tree` of the round, what a ticket of them can cost at
    /// most, and when it expires.
    async fn sizing(&self, tree: Tree, round_id: U256, now: u64) -> Result<Sizing, FeeError> {
        let unavailable = |error: eyre::Report| {
            log::error!("Fee tickets: the chain could not be read: {error:#}");
            FeeError::Unavailable("The Aztec network cannot be read right now".to_owned())
        };
        let policy = self.chain.policy(now).await.map_err(unavailable)?;
        let index = self
            .chain
            .next_index(tree, round_id)
            .await
            .map_err(unavailable)?;
        let limits = gas::limits(tree, index, self.settings.index_slack, &policy);
        Ok(Sizing {
            limits,
            cost: policy.cost(limits.l2_gas, limits.da_gas),
            expires_at: rounded_expiry(now, self.settings.ttl_seconds),
        })
    }

    fn claim(
        &self,
        e3_id: U256,
        credential: Credential,
        reissues: u32,
        priority: bool,
        now: u64,
        sizing: &Sizing,
    ) -> Claim {
        Claim {
            e3_id,
            credential,
            reissues,
            cost: sizing.cost,
            round_budget: self.settings.round_budget,
            ordinary_round_budget: self.settings.ordinary_round_budget(),
            daily_budget: self.settings.daily_budget,
            priority,
            now,
            expires_at: sizing.expires_at,
        }
    }

    fn check_budget(&self, claim: &Claim) -> Result<(), FeeError> {
        let fits = self.ledger.has_budget(claim).map_err(|error| {
            log::error!("Fee tickets: the ledger could not be read: {error}");
            FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
        })?;
        fits.map_err(|refusal| self.refused(refusal, claim.e3_id, claim.now))
    }

    /// The error of a refusal by the ledger. A spent budget is the operator's to watch: it is
    /// reported once per round (or day), and a voter is turned away.
    fn refused(&self, refusal: Refusal, e3_id: U256, now: u64) -> FeeError {
        let message = match refusal {
            Refusal::CredentialLimit => {
                "This credential has had all the tickets it may have in this round"
            }
            Refusal::Outstanding => {
                "The ticket of this credential is still valid: use it, or ask again once it has expired"
            }
            Refusal::ReservedBudget => {
                "What is left of this round's fee budget is kept for registrations and first ballots"
            }
            Refusal::RoundBudget => "The fee budget of this round is spent",
            Refusal::DailyBudget => "The daily fee budget is spent, try again after midnight UTC",
        };
        if matches!(
            refusal,
            Refusal::RoundBudget | Refusal::ReservedBudget | Refusal::DailyBudget
        ) {
            let scope = match refusal {
                Refusal::DailyBudget => now / 86_400,
                _ => 0,
            };
            let key = (if scope == 0 { e3_id } else { U256::ZERO }, scope, refusal);
            if self
                .reported
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key)
            {
                log::warn!(
                    "[e3_id={e3_id}] Fee ticket budget spent ({refusal:?}): tickets are refused until it renews or is raised"
                );
            }
        }
        FeeError::Limited(message.to_owned())
    }
}

/// What a ticket is sized to.
struct Sizing {
    limits: gas::Limits,
    /// Wei of Fee Juice the ticket can cost at most.
    cost: u128,
    expires_at: u64,
}

#[cfg(test)]
pub(in crate::server) mod tests;
