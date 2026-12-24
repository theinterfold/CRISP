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
//! kept for registrations alone, so that no cast can spend it. There is no budget that
//! a caller without a credential can use up.
//!
//! **Privacy.** The server logs no account, caller address, ticket id, tag or proof for these routes:
//! the access log names only the route template (`access_log`), the handlers log nothing per request,
//! and the ledger stores, per credential, a count and the siloed nullifier that its last ticket spends
//! (a hash of the ticket id, which is all that is needed to ask the chain whether it was used), never
//! the ticket ids it signed, an account or an address. The caller's address is held in memory for the rate window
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
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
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
/// Consecutive background passes that must see a disagreement of the count slots before the issuance
/// is suspended.
const SELF_CHECK_STREAK: u32 = 2;
/// The least `FEE_INDEX_SLACK` the server starts with.
const MIN_INDEX_SLACK: u32 = 8;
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
    /// The percentage of a round budget that no cast may use: it is for registrations.
    pub reserved_percent: u8,
    /// Tickets a pass tag or a document may have after its first, each once the last expired.
    pub reissues_per_pass: u32,
    pub reissues_per_identifier: u32,
    /// How many leaves a tree may gain between a ticket's issue and its use, which the limits cover.
    pub index_slack: u32,
    /// A round to check the count slots against at startup (`FEE_SELFCHECK_E3_ID`).
    pub selfcheck: Option<U256>,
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
            config.program_kind == crate::config::ProgramKind::Aztec,
            "FEE_TICKET_KEY needs PROGRAM_KIND=aztec: the issuer sizes tickets by the trees of `CrispAztec`, \
             which `CrispAztecVotes` (PROGRAM_KIND=aztec-votes) and `CrispAztecList` (PROGRAM_KIND=aztec-list) \
             do not keep the same way, and it cannot check who passes the gates of `CrispAztecGated` \
             (PROGRAM_KIND=aztec-gated)"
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
            config.fee_index_slack >= MIN_INDEX_SLACK,
            "FEE_INDEX_SLACK must be at least {MIN_INDEX_SLACK}: the limits of a ticket must cover the leaves \
             that others add before its transaction lands"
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
            selfcheck: config
                .fee_selfcheck_e3_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
                .map(|id| {
                    e3_id_to_u256(id.trim()).map_err(|_| {
                        anyhow::anyhow!("FEE_SELFCHECK_E3_ID must be a decimal round id")
                    })
                })
                .transpose()?,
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

    /// The part of the round budget that casts may use: the rest is for registrations.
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
    /// The remote chain accepted the input the pass staged: no ticket is needed.
    pub committed: bool,
}

/// What the issuer asks of the server's round and staging state.
#[async_trait]
pub trait RoundDirectory: Send + Sync {
    async fn open_round(&self, e3_id: U256) -> Result<OpenRound, RoundRefusal>;
    /// The staging pass with `tag` in the round, `None` if the server accepted no such pass.
    async fn staging_tag(&self, e3_id: U256, tag: B256) -> eyre::Result<Option<TagFacts>>;
    /// How many leaves of `tree` the server has indexed for the round: the census from the
    /// `MEMBER_REGISTERED` logs, the inputs from the committed ones (`INPUT_COMMITTED`). The issuer
    /// sizes tickets by the larger of this and the node's own count, and checks that they agree.
    /// `None` when the server has no index of the round to compare with.
    async fn indexed_count(&self, tree: Tree, e3_id: U256) -> eyre::Result<Option<u32>>;
}

/// The directory of this server: its availability service reads the rounds from Interfold and keeps
/// the staging tags and the census, and its store knows the inputs that were committed.
pub struct ServerRounds {
    availability: Arc<AvailabilityService>,
    store: AppData,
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
    pub fn new(availability: Arc<AvailabilityService>, store: AppData) -> Self {
        Self {
            availability,
            store,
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
        let rules =
            indexer::round_rules(&facts.custom_params).map_err(RoundRefusal::Unavailable)?;
        let (terms, allow_mock_documents) = (
            Some(RoundTerms {
                scope_hash: facts.scope_hash,
                rules,
            }),
            rules.allow_mock_documents,
        );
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
        Ok(Some(TagFacts {
            committed: state.committed,
        }))
    }

    async fn indexed_count(&self, tree: Tree, e3_id: U256) -> eyre::Result<Option<u32>> {
        match tree {
            // The roots of the census as the staging passes read them from the node's logs, the
            // unproven tail included, refreshed at most every few seconds per round.
            Tree::Census => {
                let size = self
                    .availability
                    .indexed_census_size(e3_id)
                    .await
                    .map_err(|error| eyre::eyre!("{error:#}"))?;
                Ok(Some(u32::try_from(size).unwrap_or(u32::MAX)))
            }
            // The inputs the ingest has paired, which follows the proven blocks.
            Tree::Inputs => self
                .store
                .e3(e3_id)
                .next_input_index()
                .await
                .map(Some)
                .map_err(|error| eyre::eyre!("{error:?}")),
        }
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
    /// Set when the count slots were found not to match the server's own index of a round: nothing is
    /// issued until the server is restarted with the right slots.
    degraded: AtomicBool,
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
            Arc::new(ServerRounds::new(availability, store)),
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
            degraded: AtomicBool::new(false),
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

        let (credential, reissues, priority, sizing, document) = match request {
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
                let sizing = self.sizing(Tree::Inputs, e3_id, round_id, now).await?;
                (
                    Credential::Pass(tag),
                    self.settings.reissues_per_pass,
                    // The part of the budget kept for registrations is theirs alone: a mask looks like
                    // a first ballot, and could claim it.
                    false,
                    sizing,
                    None,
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
                let sizing = self.sizing(Tree::Census, e3_id, round_id, now).await?;
                let claim = self.claim(
                    e3_id,
                    Credential::Identifier(B256::ZERO),
                    (0, true),
                    now,
                    &sizing,
                    U256::ZERO,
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
                    // What the contract pushes when this document registers.
                    Some(passport::registration_nullifier(
                        self.chain.crisp(),
                        U256::from_be_bytes(identifier.0),
                    )),
                )
            }
        };

        // A second ticket is for a transaction that did not happen: not one whose ticket was used, and
        // not a registration of a document that is registered already.
        let clock = self.expiry_clock(e3_id, credential, now).await?;
        self.ensure_unused(e3_id, credential, document, clock)
            .await?;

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
        let nullifier = ticket::spent_ticket_nullifier(self.settings.fpc, issued.ticket_id);
        let mut claim = self.claim(
            e3_id,
            credential,
            (reissues, priority),
            now,
            &sizing,
            nullifier,
        );
        claim.chain_time = clock;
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
    async fn sizing(
        &self,
        tree: Tree,
        e3_id: U256,
        round_id: U256,
        now: u64,
    ) -> Result<Sizing, FeeError> {
        let unavailable = |error: eyre::Report| {
            log::error!("Fee tickets: the chain could not be read: {error:#}");
            FeeError::Unavailable("The Aztec network cannot be read right now".to_owned())
        };
        if self.degraded.load(Ordering::Relaxed) {
            return Err(FeeError::Unavailable(
                "Fee tickets are suspended: the server's view of the round trees is wrong"
                    .to_owned(),
            ));
        }
        let policy = self.chain.policy(now).await.map_err(unavailable)?;
        let index = self.index_of(tree, e3_id, round_id).await?;
        let limits = gas::limits(tree, index, self.settings.index_slack, &policy);
        Ok(Sizing {
            limits,
            cost: policy.cost(limits.l2_gas, limits.da_gas),
            expires_at: rounded_expiry(now, self.settings.ttl_seconds),
        })
    }

    /// The index the next leaf of a tree is added at: the larger of what the node's storage says and
    /// what the server has indexed. A storage slot that does not hold the count (a contract version
    /// that moved it) reads as too few leaves and sizes tickets too small, so a disagreement beyond the
    /// slack suspends the issuance, and is reported with the round only.
    async fn index_of(&self, tree: Tree, e3_id: U256, round_id: U256) -> Result<u32, FeeError> {
        let unavailable = |what: &str, error: eyre::Report| {
            log::error!("Fee tickets: {what} could not be read: {error:#}");
            FeeError::Unavailable("The round cannot be read right now".to_owned())
        };
        let raw = self
            .chain
            .next_index(tree, round_id)
            .await
            .map_err(|error| unavailable("a tree of the round", error))?;
        let indexed = self
            .rounds
            .indexed_count(tree, e3_id)
            .await
            .map_err(|error| unavailable("the server's index of a round", error))?;
        match self.agreement(tree, raw, indexed) {
            Ok(index) => Ok(index),
            Err(message) => {
                log::error!(
                    "ALERT fee tickets: round {round_id}, {tree:?}: {message}; check FEE_CENSUS_COUNT_SLOT and FEE_INPUT_COUNT_SLOT"
                );
                crate::server::alerts::raise(
                    crate::server::alerts::Severity::Critical,
                    "fee_count_slots_disagree",
                    Some(&round_id.to_string()),
                    &format!(
                        "{tree:?}: {message}; check FEE_CENSUS_COUNT_SLOT and FEE_INPUT_COUNT_SLOT"
                    ),
                );
                Err(FeeError::Unavailable(
                    "The tree of this round cannot be sized right now".to_owned(),
                ))
            }
        }
    }

    /// The count to size by, or what is wrong with the two. The node's count leads the server's, which
    /// follows the logs: the index of a census is read with its unproven tail, so the two agree up to
    /// the slack either way; the inputs are indexed from proven blocks only, so the index may lag the
    /// node by a whole epoch, and only an index *ahead* of the node (a slot that reads too little)
    /// is a disagreement.
    fn agreement(&self, tree: Tree, raw: u32, indexed: Option<u32>) -> Result<u32, String> {
        let slack = self.settings.index_slack;
        let Some(indexed) = indexed else {
            return Ok(raw);
        };
        let disagree = match tree {
            Tree::Census => raw.abs_diff(indexed) > slack,
            Tree::Inputs => indexed > raw.saturating_add(slack),
        };
        if disagree {
            return Err(format!(
                "the storage slot holds {raw} leaves and the server's index {indexed}"
            ));
        }
        Ok(raw.max(indexed))
    }

    /// The clock the expiry of a credential's last ticket is judged by: the earlier of the server's
    /// and the chain's. A ticket stays spendable until a block is stamped past its `expires_at`, and a
    /// block's timestamp is not the wall clock (it can be behind it or, stamped by the sequencer,
    /// ahead of it), so "expired" by the server's clock alone is not yet "can no longer be used". Only a
    /// credential that has a ticket asks the node.
    async fn expiry_clock(
        &self,
        e3_id: U256,
        credential: Credential,
        now: u64,
    ) -> Result<u64, FeeError> {
        let held = self.ledger.last(e3_id, credential).map_err(|error| {
            log::error!("Fee tickets: the ledger could not be read: {error}");
            FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
        })?;
        if held.is_none() {
            return Ok(now);
        }
        let block = self.chain.latest_timestamp().await.map_err(|error| {
            log::error!("Fee tickets: the chain's clock could not be read: {error:#}");
            FeeError::Unavailable("The Aztec network cannot be read right now".to_owned())
        })?;
        Ok(now.min(block))
    }

    /// Refuse a second ticket for a transaction that happened. For a pass, the last ticket is spent
    /// (its nullifier is in the tree). For a document, it registered already: the contract's uniqueness
    /// nullifier is there, so the contract would refuse it and the ticket would pay for nothing. A
    /// document's last *ticket* being spent says nothing: a registration that was included and reverted
    /// spent its ticket without registering, and must get another.
    ///
    /// Asked only of a credential that has a ticket and whose last one has lapsed on the chain's clock
    /// (`clock`, from `expiry_clock`): before that the ledger refuses it as outstanding anyway.
    async fn ensure_unused(
        &self,
        e3_id: U256,
        credential: Credential,
        document: Option<U256>,
        clock: u64,
    ) -> Result<(), FeeError> {
        let held = self.ledger.last(e3_id, credential).map_err(|error| {
            log::error!("Fee tickets: the ledger could not be read: {error}");
            FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
        })?;
        let Some(last) = held.filter(|last| clock > last.expires_at) else {
            return Ok(());
        };
        let unavailable = |error: eyre::Report| {
            log::error!("Fee tickets: the nullifier tree could not be read: {error:#}");
            FeeError::Unavailable("The Aztec network cannot be read right now".to_owned())
        };
        match (credential, document) {
            (Credential::Identifier(_), Some(document)) => {
                if self
                    .chain
                    .nullifier_exists(document)
                    .await
                    .map_err(unavailable)?
                {
                    return Err(FeeError::Refused(
                        "This document is registered in this round already".to_owned(),
                    ));
                }
            }
            _ => {
                if self
                    .chain
                    .nullifier_exists(last.nullifier)
                    .await
                    .map_err(unavailable)?
                {
                    return Err(FeeError::Refused(
                        "The previous ticket of this credential was used: it needs no other"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Compare the count slots with the server's own index of a round, as one request would find them.
    /// Each tree the issuer reads (the census and the inputs) is checked for agreement, and a tree
    /// *verifies* its slot only with more than `FEE_INDEX_SLACK` leaves on both sides: a slot that reads
    /// 0, or the wrong thing, would pass a smaller count within the tolerance. So the result says,
    /// per tree, whether the round could verify it; a tree whose counts disagree is
    /// `Err(Disagree)` whatever the other says, and a failed read is `Err(Unread)` and says nothing
    /// about the slots.
    async fn check_slots(&self, e3_id: U256) -> Result<Verified, SlotCheck> {
        let round_id = e3_id & ((U256::from(1) << 96usize) - U256::from(1));
        let slack = self.settings.index_slack;
        let mut verified = Verified::default();
        for tree in [Tree::Census, Tree::Inputs] {
            let raw = self
                .chain
                .next_index(tree, round_id)
                .await
                .map_err(|error| SlotCheck::Unread(format!("{error:#}")))?;
            let indexed = self
                .rounds
                .indexed_count(tree, e3_id)
                .await
                .map_err(|error| SlotCheck::Unread(format!("{error:#}")))?;
            self.agreement(tree, raw, indexed)
                .map_err(|message| SlotCheck::Disagree(format!("{tree:?}: {message}")))?;
            let enough = indexed.is_some_and(|indexed| raw.min(indexed) > slack);
            match tree {
                Tree::Census => verified.census = enough,
                Tree::Inputs => verified.inputs = enough,
            }
        }
        Ok(verified)
    }

    /// The check of the count slots in the background, against `FEE_SELFCHECK_E3_ID` when set, else
    /// against the newest of `round_ids`, in passes thirty seconds apart, retried while the server's index
    /// fills and after a failed read. Each tree is verified by the first round that has more than
    /// `FEE_INDEX_SLACK` leaves in it (the census and the inputs may be verified by different rounds); the
    /// check ends when both are, and says in the log which tree was verified, by which round, and which
    /// could not be.
    ///
    /// A disagreement of the two counts is logged as an ALERT and suspends the issuance (until the
    /// server is restarted) only when **two consecutive passes** both see one: the census index is read
    /// through a cache of a few seconds and the chain moves, so a pass can catch a burst that the next
    /// one does not. A pass that sees no disagreement and compared something (it agreed, even on a tree
    /// too small to verify) resets the streak. A pass that could only not read (`Unread`) neither counts
    /// nor resets: disagreement, unread, disagreement is two consecutive disagreements, because nothing
    /// was learned between them. A read that fails is retried and suspends nothing. The per-request
    /// check (`index_of`) is not affected: it still answers 503 for any ticket whose own round disagrees.
    pub async fn run_self_check(self: Arc<Self>, round_ids: Vec<String>) {
        let mut candidates: Vec<U256> = round_ids
            .iter()
            .filter_map(|id| e3_id_to_u256(id).ok())
            .collect();
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        candidates.truncate(5);
        if let Some(chosen) = self.settings.selfcheck {
            candidates = vec![chosen];
        }
        let round = |e3_id: &U256| e3_id & ((U256::from(1) << 96usize) - U256::from(1));
        let mut verified = Verified::default();
        let mut streak = 0u32;
        for _ in 0..40 {
            let mut disagreement: Option<(U256, String)> = None;
            let mut agreed = false;
            for e3_id in &candidates {
                match self.check_slots(*e3_id).await {
                    Ok(found) => {
                        agreed = true;
                        for (tree, newly) in [
                            ("census", found.census && !verified.census),
                            ("inputs", found.inputs && !verified.inputs),
                        ] {
                            if newly {
                                log::info!(
                                    "Fee tickets: the {tree} count slot matches the server's index (verified on round {})",
                                    round(e3_id)
                                );
                            }
                        }
                        verified.census |= found.census;
                        verified.inputs |= found.inputs;
                    }
                    Err(SlotCheck::Unread(error)) => {
                        log::warn!(
                            "Fee tickets: the count slots could not be checked against round {}, trying again: {error}",
                            round(e3_id)
                        );
                    }
                    Err(SlotCheck::Disagree(message)) => {
                        disagreement.get_or_insert((*e3_id, message));
                    }
                }
            }
            if let Some((e3_id, message)) = disagreement {
                streak += 1;
                if streak >= SELF_CHECK_STREAK {
                    log::error!(
                        "ALERT fee tickets: the count slots do not match the server's index of round {}: {message}, on {streak} passes in a row; \
                         tickets are suspended, check FEE_CENSUS_COUNT_SLOT and FEE_INPUT_COUNT_SLOT",
                        round(&e3_id)
                    );
                    crate::server::alerts::raise(
                        crate::server::alerts::Severity::Page,
                        "fee_tickets_suspended",
                        Some(&e3_id.to_string()),
                        &format!("the count slots do not match the server's index: {message}; tickets are suspended"),
                    );
                    self.degraded.store(true, Ordering::Relaxed);
                    return;
                }
                log::warn!(
                    "Fee tickets: the count slots do not match the server's index of round {}: {message}; checking again before suspending the tickets",
                    round(&e3_id)
                );
            } else if agreed {
                streak = 0;
                if verified.both() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        log::warn!(
            "Fee tickets: the count slots could not be verified for {} (no round with more than {} leaves in it was found); each ticket is still checked",
            verified.missing(),
            self.settings.index_slack
        );
    }

    /// The same check, once and now, for the round the operator named: the start is refused if it
    /// cannot be read, if no tree of it has leaves enough to verify a slot, or if the counts disagree.
    /// A round that verifies only one tree starts the server and says which tree could not be verified.
    pub async fn require_slots_match(&self) -> anyhow::Result<()> {
        let Some(e3_id) = self.settings.selfcheck else {
            return Ok(());
        };
        match self.check_slots(e3_id).await {
            Ok(verified) if verified.any() => {
                log::info!("Fee tickets: the count slots of {} match the server's index of FEE_SELFCHECK_E3_ID", verified.present());
                if !verified.both() {
                    log::warn!(
                        "Fee tickets: the count slot of {} could not be verified: FEE_SELFCHECK_E3_ID has no more than FEE_INDEX_SLACK ({}) leaves in it; name a round with more in both trees",
                        verified.missing(),
                        self.settings.index_slack
                    );
                }
                Ok(())
            }
            Ok(_) => anyhow::bail!(
                "FEE_SELFCHECK_E3_ID names a round with no more than FEE_INDEX_SLACK ({}) leaves in either tree: \
                 a wrong slot would pass it, name a round with more",
                self.settings.index_slack
            ),
            Err(SlotCheck::Unread(error)) => anyhow::bail!(
                "the round of FEE_SELFCHECK_E3_ID could not be read to check the count slots: {error}"
            ),
            Err(SlotCheck::Disagree(message)) => anyhow::bail!(
                "the count slots (FEE_CENSUS_COUNT_SLOT, FEE_INPUT_COUNT_SLOT) do not match the server's index of round FEE_SELFCHECK_E3_ID: {message}"
            ),
        }
    }

    fn claim(
        &self,
        e3_id: U256,
        credential: Credential,
        (reissues, priority): (u32, bool),
        now: u64,
        sizing: &Sizing,
        nullifier: U256,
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
            chain_time: now,
            expires_at: sizing.expires_at,
            nullifier,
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
                "What is left of this round's fee budget is kept for registrations"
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
                crate::server::alerts::raise(
                    crate::server::alerts::Severity::Critical,
                    "fee_budget_spent",
                    Some(&e3_id.to_string()),
                    &format!("the fee ticket budget is spent ({refusal:?}): voters are refused tickets until it renews or is raised"),
                );
            }
        }
        FeeError::Limited(message.to_owned())
    }
}

/// Which trees a round verified the count slot of (it had more than `FEE_INDEX_SLACK` leaves in them,
/// and the two counts agreed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Verified {
    census: bool,
    inputs: bool,
}

impl Verified {
    fn any(self) -> bool {
        self.census || self.inputs
    }

    fn both(self) -> bool {
        self.census && self.inputs
    }

    /// The trees verified, for the log.
    fn present(self) -> &'static str {
        match (self.census, self.inputs) {
            (true, true) => "the census and the inputs",
            (true, false) => "the census",
            (false, true) => "the inputs",
            (false, false) => "no tree",
        }
    }

    /// The trees not verified, for the log.
    fn missing(self) -> &'static str {
        match (self.census, self.inputs) {
            (true, true) => "no tree",
            (true, false) => "the inputs",
            (false, true) => "the census",
            (false, false) => "the census and the inputs",
        }
    }
}

/// Why the count slots could not be checked against a round.
#[derive(Debug, PartialEq, Eq)]
enum SlotCheck {
    /// A read failed (the node, the server's index): nothing is known about the slots.
    Unread(String),
    /// The node's count and the server's index of the round disagree.
    Disagree(String),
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
