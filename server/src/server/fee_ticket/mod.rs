// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The issuer of fee tickets for `CrispFpc`, the Aztec fee payer that sponsors the transactions of a
//! CRISP round (`extensions/aztec/contracts/crisp_fpc`).
//!
//! A ticket is a single-use voucher signed by this server's `FEE_TICKET_KEY` for one account; the
//! contract pays for whatever transaction that account sends with it, up to the caps of its policy.
//! So tickets are money, and the issuer gives them only against something that costs more than
//! asking: a credential that CRISP already makes scarce.
//!
//! - **cast** (a vote, a re-vote or a mask): the tag of a staging pass this server accepted for the
//!   round. A pass proves, anonymously, that its sender holds the key of some registered slot, and
//!   a slot has a few passes a round. A tag gets [`FeeSettings::tickets_per_pass`] tickets, one for
//!   the cast and a few for retries.
//! - **register**: the ZKPassport proof that the registration will carry, checked as the contract
//!   checks it (`passport`). A document gets [`FeeSettings::tickets_per_identifier`] tickets a round.
//!
//! Besides the credential's own limit, every round and every UTC day has a hard budget of tickets
//! (`ledger`). There is no budget that a caller without a credential can use up.
//!
//! **Privacy.** The server logs no account, caller address, ticket id, tag or proof for these routes:
//! the access log names only the route template (`access_log`), the handlers log nothing per request,
//! and the ledger stores counts under credentials, never the ticket ids it signed, so the issuer cannot
//! compute the nullifiers its tickets spend. The caller's address is held in memory for the rate window
//! and nowhere else. The credential reaches the server anyway (it is the point), but a tag or a
//! document identifier is not an account: the account that will send the transaction is a fresh
//! throwaway of the app, and the server learns it only from this request.

mod ledger;
mod passport;
mod poseidon2;
mod registry;
mod ticket;

pub use ledger::FeeLedger;
pub use passport::RoundRules;

use crate::config::Config;
use crate::server::{
    data_availability::AvailabilityService, indexer, models::e3_id_to_u256, rate_limit::RateLimiter,
};
use alloy::{
    primitives::{uint, B256, U256},
    signers::local::PrivateKeySigner,
};
use async_trait::async_trait;
use ledger::{Claim, Credential, Refusal};
use passport::{BbOuterVerifier, PassportError, PassportGate, PassportPolicy, RoundTerms};
use poseidon2::FIELD_MODULUS;
use registry::{NodeStorage, ZkPassportRegistry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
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

/// A hostname's ZKPassport hash (`scope_hash` of the SDK): SHA-256 truncated to 31 bytes.
fn sha256_to_field(bytes: &[u8]) -> U256 {
    U256::from_be_slice(&Sha256::digest(bytes)) >> 8
}

/// What the issuer is configured with.
#[derive(Clone, Copy, Debug)]
pub struct FeeSettings {
    /// The `CrispFpc` that pays.
    pub fpc: U256,
    pub l1_chain_id: u64,
    pub rollup_version: u64,
    pub ttl_seconds: u64,
    pub round_budget: u64,
    pub daily_budget: u64,
    pub ticket_cost: u64,
    pub tickets_per_pass: u32,
    pub tickets_per_identifier: u32,
    /// `None`: registration tickets are off.
    pub passport: Option<PassportSettings>,
}

#[derive(Clone, Copy, Debug)]
pub struct PassportSettings {
    pub domain: U256,
    pub registry: U256,
    pub validity_seconds: u64,
    pub allow_mock_documents: bool,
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
        let fpc = field(
            config.fee_fpc_address.as_deref().ok_or_else(|| {
                anyhow::anyhow!("FEE_FPC_ADDRESS is required with FEE_TICKET_KEY")
            })?,
            "FEE_FPC_ADDRESS",
        )?;
        let l1_chain_id = required(config.fee_l1_chain_id, "FEE_L1_CHAIN_ID")?;
        let rollup_version = required(config.fee_rollup_version, "FEE_ROLLUP_VERSION")?;
        let round_budget = required(config.fee_round_budget_fj, "FEE_ROUND_BUDGET_FJ")?;
        let daily_budget = required(config.fee_daily_budget_fj, "FEE_DAILY_BUDGET_FJ")?;
        let ticket_cost = config.fee_ticket_cost_fj;
        anyhow::ensure!(
            ticket_cost > 0,
            "FEE_TICKET_COST_FJ must be greater than zero"
        );
        anyhow::ensure!(
            round_budget >= ticket_cost && daily_budget >= ticket_cost,
            "FEE_ROUND_BUDGET_FJ and FEE_DAILY_BUDGET_FJ must cover at least one ticket (FEE_TICKET_COST_FJ)"
        );
        anyhow::ensure!(
            config.fee_tickets_per_pass > 0 && config.fee_tickets_per_identifier > 0,
            "FEE_TICKETS_PER_PASS and FEE_TICKETS_PER_IDENTIFIER must be greater than zero"
        );
        anyhow::ensure!(
            (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&config.fee_ticket_ttl_seconds),
            "FEE_TICKET_TTL_SECONDS must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}: \
             the expiry is rounded down by up to ten minutes and must leave time to prove"
        );
        anyhow::ensure!(
            !(config.fee_allow_mock_documents && l1_chain_id == 1),
            "FEE_ALLOW_MOCK_DOCUMENTS must stay false on mainnet (FEE_L1_CHAIN_ID=1): a mock document is free to mint"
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
                            && !domain
                                .bytes()
                                .any(|byte| b"\t\n\r #/:?".contains(&byte)),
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
                    allow_mock_documents: config.fee_allow_mock_documents,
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
            ticket_cost,
            tickets_per_pass: config.fee_tickets_per_pass,
            tickets_per_identifier: config.fee_tickets_per_identifier,
            passport,
        }))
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

/// A ticket as the route answers it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketResponse {
    pub ticket_id: String,
    pub expires_at: String,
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
}

pub enum RoundRefusal {
    /// The round is unknown, of another program, or its window has closed.
    Closed(&'static str),
    Unavailable(eyre::Report),
}

/// What the issuer asks of the server's round and staging state.
#[async_trait]
pub trait RoundDirectory: Send + Sync {
    async fn open_round(&self, e3_id: U256) -> Result<OpenRound, RoundRefusal>;
    /// Whether the server accepted a staging pass with `tag` in the round.
    fn staging_tag_accepted(&self, e3_id: U256, tag: B256) -> eyre::Result<bool>;
}

/// The directory of this server: its availability service reads the rounds from Interfold and keeps
/// the staging tags.
pub struct ServerRounds {
    availability: Arc<AvailabilityService>,
    /// Whether this server is `PROGRAM_KIND=aztec-votes`, whose rounds have no registration proof.
    votes: bool,
    /// Rounds do not change once requested: one read of Interfold serves every ticket, and the
    /// closing of the window.
    rounds: Mutex<HashMap<U256, OpenRound>>,
}

impl ServerRounds {
    pub fn new(availability: Arc<AvailabilityService>, votes: bool) -> Self {
        Self {
            availability,
            votes,
            rounds: Mutex::default(),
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
        let facts = match self.availability.ticket_round_facts(e3_id).await {
            Ok(facts) => facts,
            Err(error) => {
                return Err(
                    match crate::server::data_availability::input_rejection_message(&error) {
                        Some(message) => RoundRefusal::Closed(message),
                        None => RoundRefusal::Unavailable(eyre::eyre!("{error:#}")),
                    },
                )
            }
        };
        let terms = if self.votes {
            None
        } else {
            let rules =
                indexer::round_rules(&facts.custom_params).map_err(RoundRefusal::Unavailable)?;
            Some(RoundTerms {
                scope_hash: facts.scope_hash,
                rules,
            })
        };
        let round = OpenRound {
            input_end: facts.input_end,
            terms,
        };
        self.rounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(e3_id, round);
        Ok(round)
    }

    fn staging_tag_accepted(&self, e3_id: U256, tag: B256) -> eyre::Result<bool> {
        self.availability
            .staging_tag_accepted(e3_id, tag)
            .map_err(|error| eyre::eyre!("{error:#}"))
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
    passport: Option<PassportGate>,
    /// Caller windows. The addresses live here, in memory, for a minute.
    limiter: RateLimiter,
    /// Whether a forwarded address identifies the caller (`TRUST_PROXY_HEADERS`).
    trust_proxy_headers: bool,
}

impl FeeTicketService {
    /// The issuer of this server, or `None` without `FEE_TICKET_KEY`.
    pub fn from_config(
        config: &Config,
        availability: Arc<AvailabilityService>,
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
        let passport = settings
            .passport
            .map(|passport| -> anyhow::Result<PassportGate> {
                let node = config
                    .aztec_node_url
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("AZTEC_NODE_URL is required"))?;
                Ok(PassportGate::new(
                    PassportPolicy {
                        domain: passport.domain,
                        rollup_version: settings.rollup_version,
                        validity_seconds: passport.validity_seconds,
                        allow_mock_documents: passport.allow_mock_documents,
                    },
                    ZkPassportRegistry::new(
                        Arc::new(
                            NodeStorage::new(node).map_err(|error| anyhow::anyhow!("{error:#}"))?,
                        ),
                        passport.registry,
                    ),
                    Arc::new(
                        BbOuterVerifier::new(&config.bb_binary_path, config.bb_crs_path.as_deref())
                            .map_err(|error| anyhow::anyhow!("{error:#}"))?,
                    ),
                ))
            })
            .transpose()?;
        let ledger = availability.fee_ledger().clone();
        log::info!(
            "Fee tickets are issued for the FPC at {:#x} on chain {} (rollup {}), signer public key 0x{}; registration tickets {}",
            settings.fpc,
            settings.l1_chain_id,
            settings.rollup_version,
            hex::encode(signer.public_key()),
            if passport.is_some() { "on" } else { "off" },
        );
        let mut service = Self::new(
            settings,
            signer,
            ledger,
            Arc::new(ServerRounds::new(availability, config.is_aztec_votes())),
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
        passport: Option<PassportGate>,
    ) -> Self {
        Self {
            settings,
            signer,
            ledger,
            rounds,
            passport,
            limiter: RateLimiter::with_limits(PER_CALLER_PER_MINUTE, usize::MAX),
            trust_proxy_headers: false,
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
        let cost = match request {
            Request::Cast { .. } => 1,
            Request::Register { .. } => REGISTER_COST,
        };
        if self.limiter.check_caller_cost(caller, cost).is_err() {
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
        let (credential, credential_limit) = match request {
            Request::Cast { tag } => {
                let accepted = self
                    .rounds
                    .staging_tag_accepted(e3_id, tag)
                    .map_err(|error| {
                        log::error!("Fee tickets: the staging tags could not be read: {error:#}");
                        FeeError::Unavailable(
                            "The staging passes cannot be read right now".to_owned(),
                        )
                    })?;
                if !accepted {
                    return Err(FeeError::Refused(
                        "No staging pass with this tag was accepted for this round".to_owned(),
                    ));
                }
                (Credential::Pass(tag), self.settings.tickets_per_pass)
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
                // Verifying a proof costs work: do not start when the budgets are spent.
                self.check_budget(e3_id, now)?;
                let identifier = gate.verify(&proof, account, terms, now).await.map_err(
                    |error| match error {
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
                    },
                )?;
                (
                    Credential::Identifier(identifier),
                    self.settings.tickets_per_identifier,
                )
            }
        };

        // Signed before it is counted: a ticket that fails to sign costs nothing, and one that is
        // counted always has a signature to send.
        let expires_at = rounded_expiry(now, self.settings.ttl_seconds);
        let issued = self
            .signer
            .issue(
                self.settings.fpc,
                self.settings.l1_chain_id,
                self.settings.rollup_version,
                account,
                expires_at,
            )
            .map_err(|error| {
                log::error!("Fee tickets: signing failed: {error:#}");
                FeeError::Unavailable("The ticket could not be signed".to_owned())
            })?;
        let taken = self
            .ledger
            .take(Claim {
                e3_id,
                credential,
                credential_limit,
                cost: self.settings.ticket_cost,
                round_budget: self.settings.round_budget,
                daily_budget: self.settings.daily_budget,
                now,
            })
            .map_err(|error| {
                log::error!("Fee tickets: the ledger could not be written: {error}");
                FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
            })?;
        match taken {
            Ok(()) => {}
            Err(Refusal::CredentialLimit) => {
                return Err(FeeError::Limited(
                    "This credential has had all the tickets it may have in this round".to_owned(),
                ))
            }
            Err(Refusal::RoundBudget) => return Err(self.budget_spent(Refusal::RoundBudget, e3_id)),
            Err(Refusal::DailyBudget) => return Err(self.budget_spent(Refusal::DailyBudget, e3_id)),
        }
        Ok(TicketResponse {
            ticket_id: issued.ticket_id.to_string(),
            expires_at: issued.expires_at.to_string(),
            signature: format!("0x{}", hex::encode(issued.signature)),
        })
    }

    fn check_budget(&self, e3_id: U256, now: u64) -> Result<(), FeeError> {
        let fits = self
            .ledger
            .has_budget(
                e3_id,
                self.settings.ticket_cost,
                self.settings.round_budget,
                self.settings.daily_budget,
                now,
            )
            .map_err(|error| {
                log::error!("Fee tickets: the ledger could not be read: {error}");
                FeeError::Unavailable("The ticket ledger is unavailable".to_owned())
            })?;
        fits.map_err(|refusal| self.budget_spent(refusal, e3_id))
    }

    /// A budget is the operator's to watch: it is spent, and a voter is turned away.
    fn budget_spent(&self, refusal: Refusal, e3_id: U256) -> FeeError {
        log::warn!(
            "[e3_id={e3_id}] Fee ticket budget spent ({refusal:?}): tickets are refused until it renews or is raised"
        );
        FeeError::Limited(
            match refusal {
                Refusal::DailyBudget => {
                    "The daily fee budget is spent, try again after midnight UTC"
                }
                _ => "The fee budget of this round is spent",
            }
            .to_owned(),
        )
    }
}

#[cfg(test)]
pub(in crate::server) mod tests;
