// SPDX-License-Identifier: LGPL-3.0-only

//! Staging of ciphertexts for rounds whose inputs are accepted on a remote chain.
//!
//! The remote contract verifies the ballot proof, so there is no L1 job to run: the server checks
//! that the bytes are the ciphertext the voter committed to, keeps them, and attests that it holds
//! them. The remote contract then accepts the input only with that attestation. The ingest task
//! pairs each accepted input with its staged bytes (`remote_input::ingest_round`).

use super::staging_pass::{BbVerifier, RoundWindow, StagingLimits, StagingPasses};
use super::*;
use crate::config::ProgramKind;
use crate::server::models::StagingPassSubmission;
use crate::server::repo::CRISP_KEY_PREFIX;
use crisp_aztec_ingest::{AztecInputSource, AztecNode};
use crisp_remote_input::{Attestation, AvailabilityAttester, InputStatement, RemoteInputSource};
use sha2::Digest;

/// The part of a remote program's configuration that staging needs.
#[derive(Clone)]
pub(super) struct RemoteInputs {
    attester: AvailabilityAttester,
    pub(super) source: Arc<dyn RemoteInputSource>,
    ttl_seconds: u64,
    pub(super) passes: Arc<StagingPasses>,
    /// The most staged bytes one round may hold, whatever its census (`STAGING_ROUND_SHARE_PERCENT`
    /// of the allowance).
    round_max_bytes: u64,
    /// Whether to stage for rounds whose census is free to fill (`STAGING_ALLOW_MOCK_ROUNDS`).
    allow_mock_rounds: bool,
    /// Whether uncast staged bytes are released once their attestation expired
    /// (`STAGING_RELEASE_EXPIRED`).
    release_expired: bool,
    /// How long past its expiry a staged object is kept (`STAGING_RELEASE_MARGIN_SECONDS`).
    release_margin_seconds: u64,
}

impl RemoteInputs {
    /// A remote program with the given source and passes, signed by a throwaway key.
    #[cfg(test)]
    pub(super) fn for_test(source: Arc<dyn RemoteInputSource>, passes: StagingPasses) -> Self {
        Self {
            attester: AvailabilityAttester::new(PrivateKeySigner::random(), 31_337, Address::ZERO),
            source,
            ttl_seconds: 900,
            passes: Arc::new(passes),
            round_max_bytes: u64::MAX,
            allow_mock_rounds: true,
            release_expired: false,
            release_margin_seconds: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn releasing_expired(mut self) -> Self {
        self.release_expired = true;
        self
    }

    #[cfg(test)]
    pub(super) fn with_release_margin(mut self, seconds: u64) -> Self {
        self.release_margin_seconds = seconds;
        self
    }

    #[cfg(test)]
    pub(super) fn with_round_max_bytes(mut self, bytes: u64) -> Self {
        self.round_max_bytes = bytes;
        self
    }

    #[cfg(test)]
    pub(super) fn refusing_mock_rounds(mut self) -> Self {
        self.allow_mock_rounds = false;
        self
    }

    /// The most staged bytes the registrations of the round could stage, once its census is known.
    /// The census is read by the check of a pass, so a request that has not been through that check
    /// has no census bound: an unread census, like an empty one, says nothing about the round.
    fn census_quota(&self, e3_id: U256) -> Option<u64> {
        self.passes.census_size(e3_id).map(|registrations| {
            registrations
                .saturating_mul(u64::from(self.passes.max_requests()))
                .saturating_mul(e3_data_availability::MAX_OBJECT_BYTES as u64)
        })
    }

    /// `None` for an instance that serves the L1 program.
    pub(super) fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        if !config.is_aztec() {
            return Ok(None);
        }
        let node = AztecNode::new(required(
            config.aztec_node_url.as_deref(),
            "AZTEC_NODE_URL",
        )?)
        .map_err(from_eyre)?;
        let source = AztecInputSource::new(
            node,
            config.aztec_contract().map_err(anyhow::Error::from)?,
            config
                .interfold_address
                .parse()
                .map_err(|error| anyhow::anyhow!("the Interfold address is invalid: {error}"))?,
            config.aztec_start_block,
        );
        let source = match config.program_kind {
            // A votes round proves membership of a bound staging key, not of the census.
            ProgramKind::AztecVotes => source.with_staging_roots(),
            ProgramKind::AztecList => source.with_list_root(),
            ProgramKind::Aztec | ProgramKind::AztecGated | ProgramKind::Crisp => source,
        };
        // The proven clock is only read for the release of expired staged bytes.
        let source = if config.staging_release_expired {
            source.with_proven_timestamps()
        } else {
            source
        };
        let signer = config
            .private_key
            .parse()
            .map_err(|error| anyhow::anyhow!("invalid signer key: {error}"))?;
        let program = config
            .e3_program_address
            .parse()
            .map_err(|error| anyhow::anyhow!("the E3 program address is invalid: {error}"))?;
        let verifier = BbVerifier::new(
            &config.bb_binary_path,
            required(
                config.staging_pass_vk_path.as_deref(),
                "STAGING_PASS_VK_PATH",
            )?,
            config.bb_crs_path.as_deref(),
        )?;
        let passes = StagingPasses::new(
            Arc::new(verifier),
            config.staging_max_requests_per_slot,
            config.chain_id,
            program,
        )
        .with_limits(StagingLimits::from_config(config));
        Ok(Some(Self {
            attester: AvailabilityAttester::new(signer, config.chain_id, program),
            source: Arc::new(source),
            ttl_seconds: config.aztec_attestation_ttl_seconds,
            passes: Arc::new(
                passes
                    .for_kind(config.program_kind)
                    .with_trusted_gates(config.trusted_gates()?),
            ),
            // At least one object, or a round could stage nothing.
            round_max_bytes: (u128::from(config.data_availability_max_pending_bytes)
                * u128::from(config.staging_round_share_percent)
                / 100)
                .try_into()
                .unwrap_or(u64::MAX)
                .max(e3_data_availability::MAX_OBJECT_BYTES as u64),
            allow_mock_rounds: config.staging_allows_mock_rounds(),
            release_expired: config.staging_release_expired,
            release_margin_seconds: config.staging_release_margin_seconds,
        }))
    }
}

/// One ciphertext a voter asks the server to attest.
pub struct RemoteInputRequest {
    pub e3_id: String,
    pub slot: Address,
    pub ciphertext: Vec<u8>,
    pub commitment: B256,
    pub parent_index_plus_one: u64,
    pub staging_pass: StagingPassSubmission,
    /// Who sent it, as the rate limiter knows them: junk proofs are held against the sender.
    pub caller: String,
}

/// Why a round does not accept a staged input, judged from the chain facts of its L1 request.
fn check_round_accepts(
    round_program: Address,
    configured_program: Address,
    input_end: u64,
    now: u64,
) -> Result<(), InputRejected> {
    if round_program != configured_program {
        return Err(InputRejected("The round belongs to another program"));
    }
    if now >= input_end {
        return Err(InputRejected("The input window has closed"));
    }
    Ok(())
}

const FREE_CENSUS_REFUSED: &str =
    "This server does not stage inputs for rounds that anyone can register for free: they accept mock documents, or name no gate this server trusts";

/// What the fee ticket issuer needs of a round that takes inputs.
pub(in crate::server) struct TicketRoundFacts {
    pub(in crate::server) input_end: u64,
    /// The round's `customParams`, which hold the rules its registrations prove.
    pub(in crate::server) custom_params: Vec<u8>,
    /// The ZKPassport scope of the round: `sha256("crisp-aztec:<L1 chain>:<program>:<e3 id>") >> 8`,
    /// what `CRISPAztecProgram.scopeHashOf` computes and its registrations are bound to.
    pub(in crate::server) scope_hash: U256,
}

/// The staging key: the bytes of one round, so a round's objects go together.
pub(super) fn staging_key(e3_id: U256, content_hash: B256) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&e3_id.to_be_bytes::<32>());
    key[32..].copy_from_slice(content_hash.as_slice());
    key
}

/// Marks an object whose attestation no longer matters: the remote chain accepted its input.
pub(super) const NEVER_EXPIRES: u64 = u64::MAX;

pub(super) fn expiry_of(value: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(value).ok().map(u64::from_be_bytes)
}

/// The bytes held in `remote_objects`, in total and by round. Kept beside the tree and changed
/// only with it, so a request reads two numbers where it once read every staged object.
#[derive(Debug, Default)]
pub(super) struct StagedBytes {
    total: u64,
    rounds: HashMap<U256, u64>,
}

impl StagedBytes {
    /// Count what `objects` holds. Run once at startup.
    pub(super) fn load(objects: &Tree) -> sled::Result<Self> {
        let mut staged = Self::default();
        for entry in objects.iter() {
            let (key, value) = entry?;
            if key.len() == 64 {
                staged.add(U256::from_be_slice(&key[..32]), value.len() as u64);
            }
        }
        Ok(staged)
    }

    fn add(&mut self, e3_id: U256, bytes: u64) {
        self.total = self.total.saturating_add(bytes);
        let round = self.rounds.entry(e3_id).or_default();
        *round = round.saturating_add(bytes);
    }

    fn remove(&mut self, e3_id: U256, bytes: u64) {
        self.total = self.total.saturating_sub(bytes);
        if let Some(round) = self.rounds.get_mut(&e3_id) {
            *round = round.saturating_sub(bytes);
            if *round == 0 {
                self.rounds.remove(&e3_id);
            }
        }
    }

    fn round(&self, e3_id: U256) -> u64 {
        self.rounds.get(&e3_id).copied().unwrap_or(0)
    }
}

impl AvailabilityService {
    /// The source of the remote inputs, when this instance serves a remote program.
    pub fn remote_source(&self) -> Option<Arc<dyn RemoteInputSource>> {
        self.remote
            .as_ref()
            .map(|remote| Arc::clone(&remote.source))
    }

    /// The signer of the attestations: its address, and the public key (`x || y`) that the remote
    /// contract stores to verify them.
    pub fn remote_signer(&self) -> Option<(Address, [u8; 64])> {
        self.remote.as_ref().map(|remote| {
            (
                remote.attester.signer_address(),
                remote.attester.signer_public_key(),
            )
        })
    }

    /// Stage one ciphertext of a round and attest that this service holds it.
    ///
    /// The request carries a staging pass, which is checked first (`admit_staging_pass`): it is what
    /// keeps anyone from filling the storage with bytes that are never cast, while the server still
    /// cannot tell a vote from a mask. The ballot proof is not checked here: the remote contract
    /// verifies it before it accepts the input. What the attestation promises is availability, so
    /// the bytes are checked against the commitment the voter proves, and stored before the
    /// signature leaves the service.
    ///
    /// A pass is spent by a request it was valid for. A request refused for what the caller sent
    /// (a closed window, bytes that do not match the commitment) keeps its pass spent, so one pass
    /// cannot be used to make the server verify proofs again and again; a failure of the server or
    /// of a chain it reads gives the pass back.
    pub async fn stage_remote_input(
        &self,
        request: RemoteInputRequest,
    ) -> anyhow::Result<Attestation> {
        let e3_id = canonical_e3_id(&request.e3_id)
            .map_err(|_| reject_input("The E3 identifier is invalid"))?;
        let e3_id_value =
            e3_id_to_u256(&e3_id).map_err(|_| reject_input("The E3 identifier is invalid"))?;
        e3_data_availability::validate_object_bytes(&request.ciphertext)
            .map_err(|_| reject_input("The encrypted vote is empty or too large"))?;
        let statement = InputStatement::new(
            e3_id_value,
            keccak256(&request.ciphertext),
            request.commitment,
            request.slot,
            request.parent_index_plus_one,
        )
        .map_err(|_| reject_input("The parent index is invalid"))?;

        if self
            .round_records
            .get(format!("{CRISP_KEY_PREFIX}{e3_id}"))?
            .is_none()
        {
            return Err(reject_input("The round is not known to this server"));
        }

        // What costs a proof verification comes after what is known without one: a closed window,
        // and a full store, which would otherwise let one valid pass be retried forever. The
        // census bound waits for the pass: it needs the census, which the pass check reads.
        self.refuse_closed_window(e3_id_value).await?;
        self.ensure_remote_capacity(
            e3_id_value,
            statement.ciphertext_hash,
            request.ciphertext.len(),
        )?;

        let ticket = self
            .admit_staging_pass(e3_id_value, &request, statement.ciphertext_hash)
            .await?;
        let attested = self.attest_staged(e3_id_value, &request, &statement).await;
        if let Err(error) = &attested {
            if input_rejection_message(error).is_none() {
                if let Err(release) = self.return_staging_tag(&ticket) {
                    warn!("Could not give back a staging tag: {release:#}");
                }
            }
        }
        attested
    }

    /// The facts of a round that takes inputs now, or a refusal that names why not (an unknown
    /// round, another program's, a closed window). The same judgement as staging makes: tickets are
    /// for transactions that a round can still use.
    pub(in crate::server) async fn ticket_round_facts(
        &self,
        e3_id: U256,
    ) -> anyhow::Result<TicketRoundFacts> {
        let remote = self
            .remote
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this instance does not serve a remote program"))?;
        if self
            .round_records
            .get(format!("{CRISP_KEY_PREFIX}{e3_id}"))?
            .is_none()
        {
            return Err(reject_input("The round is not known to this server"));
        }
        let e3 = self
            .interfold_read()
            .await?
            .get_e3(e3_id)
            .await
            .map_err(from_eyre)?;
        let input_end = duration_u64(e3.inputWindow[1], "input deadline")?;
        check_round_accepts(
            e3.e3Program,
            self.e3_program_address,
            input_end,
            wall_clock_seconds(),
        )?;
        let scope = format!(
            "crisp-aztec:{}:0x{}:{e3_id}",
            remote.passes.chain_id(),
            hex::encode(self.e3_program_address)
        );
        Ok(TicketRoundFacts {
            input_end,
            custom_params: e3.customParams.to_vec(),
            scope_hash: U256::from_be_slice(&sha2::Sha256::digest(scope.as_bytes())) >> 8,
        })
    }

    /// Refuse a round of another program, whose input window has closed by the local clock, or whose
    /// census is free to fill when this server does not stage for those, before any proof is
    /// verified. The program, the deadline and the parameters of a round never change, so one read
    /// of Interfold serves every request; the chain clock decides in `attest_staged`.
    async fn refuse_closed_window(&self, e3_id: U256) -> anyhow::Result<()> {
        let remote = self
            .remote
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this instance does not serve a remote program"))?;
        let window = match remote.passes.cached_window(e3_id) {
            Some(window) => window,
            None => {
                let e3 = self
                    .interfold_read()
                    .await?
                    .get_e3(e3_id)
                    .await
                    .map_err(from_eyre)?;
                let window = RoundWindow {
                    program: e3.e3Program,
                    input_end: duration_u64(e3.inputWindow[1], "input deadline")?,
                    free_census: remote
                        .passes
                        .census_is_free(e3.e3Program, &e3.customParams)?,
                };
                remote.passes.cache_window(e3_id, window);
                window
            }
        };
        check_round_accepts(
            window.program,
            self.e3_program_address,
            window.input_end,
            wall_clock_seconds(),
        )?;
        if window.free_census && !remote.allow_mock_rounds {
            return Err(reject_input(FREE_CENSUS_REFUSED));
        }
        Ok(())
    }

    /// The part of staging a spent pass pays for: the round's window, the bytes against their
    /// commitment, durable storage and the signature.
    async fn attest_staged(
        &self,
        e3_id_value: U256,
        request: &RemoteInputRequest,
        statement: &InputStatement,
    ) -> anyhow::Result<Attestation> {
        let remote = self
            .remote
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this instance does not serve a remote program"))?;
        let e3 = self
            .interfold_read()
            .await?
            .get_e3(e3_id_value)
            .await
            .map_err(from_eyre)?;
        check_round_accepts(
            e3.e3Program,
            self.e3_program_address,
            duration_u64(e3.inputWindow[1], "input deadline")?,
            self.chain_timestamp().await?,
        )?;

        // The proof binds the commitment, not the bytes: check the bytes against it before this
        // service attests to them.
        self.validate_input_ciphertext(
            e3_id_value,
            Bytes::from(request.ciphertext.clone()),
            request.commitment,
        )
        .await?;

        // The remote chain compares `expiresAt` with its own clock. A chain that has produced no
        // block for a while lags the wall clock, and the next block takes the later time.
        let remote_now = remote.source.latest_timestamp().await.map_err(from_eyre)?;
        let expires_at = remote_now
            .max(wall_clock_seconds())
            .checked_add(remote.ttl_seconds)
            .ok_or_else(|| anyhow::anyhow!("attestation expiry overflows u64"))?;

        // The attestation outlives this request, so the bytes are durable before it is signed.
        self.admit_remote_object(
            e3_id_value,
            statement.ciphertext_hash,
            &request.ciphertext,
            expires_at,
        )?;
        remote
            .attester
            .attest(statement, expires_at)
            .map_err(from_eyre)
    }

    /// Keep the bytes of a staged input until its round is over. With `staging_release_expired` on
    /// (default off) they also go once the attestation `expires_at` signed for them has lapsed and
    /// the remote chain never accepted the input (`release_expired_remote_objects`).
    ///
    /// The staged bytes are bounded like the pending objects of the L1 path. Unlike that path they
    /// are not backed by a verified proof, so the bound, the round's share of it and the caller
    /// limits of the route are all that stop unproved bytes from filling the allowance.
    pub(in crate::server) fn admit_remote_object(
        &self,
        e3_id: U256,
        content_hash: B256,
        ciphertext: &[u8],
        expires_at: u64,
    ) -> anyhow::Result<()> {
        let key = staging_key(e3_id, content_hash);
        self.store_remote_object(e3_id, content_hash, ciphertext, expires_at)?;
        self.confirm_staged(key)
    }

    /// The bytes and their expiry, stored and counted under the storage lock, together: a release
    /// takes the same lock, so it sees both or neither.
    fn store_remote_object(
        &self,
        e3_id: U256,
        content_hash: B256,
        ciphertext: &[u8],
        expires_at: u64,
    ) -> anyhow::Result<()> {
        let key = staging_key(e3_id, content_hash);
        let _storage = lock(&self.storage);
        self.ensure_remote_capacity(e3_id, content_hash, ciphertext.len())?;
        self.ensure_census_capacity(e3_id, content_hash, ciphertext.len())?;
        if !self.remote_objects.contains_key(key)? {
            self.remote_objects.insert(key, ciphertext)?;
            lock(&self.staged_bytes).add(e3_id, ciphertext.len() as u64);
            self.remote_objects.flush()?;
        }
        // A later attestation for the same bytes extends their life; an accepted input keeps them.
        self.staging_expiry.update_and_fetch(key, |held| {
            let held = held.and_then(expiry_of).unwrap_or(0);
            Some(held.max(expires_at).to_be_bytes().to_vec())
        })?;
        self.staging_expiry.flush()?;
        Ok(())
    }

    /// Put the stored bytes on the disk, outside the storage lock (the scan of the blob directory
    /// must not hold up every other staging), and check that they are still there before the
    /// caller signs: a release that landed during the scan removed them and their expiry, and an
    /// attestation for deleted bytes is the loss this exists to prevent.
    fn confirm_staged(&self, key: [u8; 64]) -> anyhow::Result<()> {
        self.make_staged_durable()?;
        let _storage = lock(&self.storage);
        anyhow::ensure!(
            self.remote_objects.contains_key(key)?,
            "the staged bytes were released while they were put on the disk; stage them again"
        );
        Ok(())
    }

    /// Put the file sled wrote for a staged ciphertext on the disk. A secure-size ciphertext is past
    /// sled's inline threshold, so it is a file under `blobs/`, which `Tree::flush` does not sync
    /// (recovery skips a log entry whose file is missing). The attestation outlives a crash or a
    /// power loss, so the bytes must too, or an input the chain accepted has no bytes anywhere.
    /// Files already synced are not synced again.
    fn make_staged_durable(&self) -> anyhow::Result<usize> {
        let Some(blobs) = &self.blob_sync else {
            return Ok(0);
        };
        blobs
            .sync_new()
            .map_err(|error| anyhow::anyhow!("could not sync the staged ciphertext: {error}"))
    }

    /// Whether `len` more bytes fit the staging allowance, and the share of it that the round may
    /// use. Bytes already staged cost nothing again. Reads two counters, not the store. It needs no
    /// pass: it is what a request is held to before its pass is checked.
    pub(super) fn ensure_remote_capacity(
        &self,
        e3_id: U256,
        content_hash: B256,
        len: usize,
    ) -> anyhow::Result<()> {
        if self
            .remote_objects
            .contains_key(staging_key(e3_id, content_hash))?
        {
            return Ok(());
        }
        let len = len as u64;
        let staged = lock(&self.staged_bytes);
        anyhow::ensure!(
            staged.total.saturating_add(len) <= self.max_pending_bytes,
            "staged input storage is full; configured limit is {} bytes",
            self.max_pending_bytes
        );
        if let Some(remote) = &self.remote {
            anyhow::ensure!(
                staged.round(e3_id).saturating_add(len) <= remote.round_max_bytes,
                "the staged inputs of this round are at its quota of {} bytes",
                remote.round_max_bytes
            );
        }
        Ok(())
    }

    /// Whether `len` more bytes stay within what the round's registrations could stage. Run after
    /// the pass check has read the census, and before the proof is verified: an unread or empty
    /// census has no bound, so a request cannot be refused for a census the server has not seen.
    pub(super) fn ensure_census_capacity(
        &self,
        e3_id: U256,
        content_hash: B256,
        len: usize,
    ) -> anyhow::Result<()> {
        let Some(quota) = self
            .remote
            .as_ref()
            .and_then(|remote| remote.census_quota(e3_id))
        else {
            return Ok(());
        };
        if self
            .remote_objects
            .contains_key(staging_key(e3_id, content_hash))?
        {
            return Ok(());
        }
        anyhow::ensure!(
            lock(&self.staged_bytes)
                .round(e3_id)
                .saturating_add(len as u64)
                <= quota,
            "the staged inputs of this round are at what its registrations could stage, {quota} bytes"
        );
        Ok(())
    }

    /// The bytes staged for `content_hash` in round `e3_id`.
    pub fn remote_object(
        &self,
        e3_id: U256,
        content_hash: B256,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .remote_objects
            .get(staging_key(e3_id, content_hash))?
            .map(|bytes| bytes.to_vec()))
    }

    /// Whether the expiry release is on (`STAGING_RELEASE_EXPIRED`). Off, staged bytes stay until
    /// their round ends.
    pub fn releases_expired(&self) -> bool {
        self.remote
            .as_ref()
            .is_some_and(|remote| remote.release_expired)
    }

    /// Keep the staged bytes of an input the remote chain accepted until the round is over,
    /// whatever became of the attestation that was signed for them.
    pub fn keep_remote_object(&self, e3_id: U256, content_hash: B256) -> anyhow::Result<()> {
        let _storage = lock(&self.storage);
        let key = staging_key(e3_id, content_hash);
        let kept = self
            .staging_expiry
            .get(key)?
            .and_then(|held| expiry_of(&held))
            == Some(NEVER_EXPIRES);
        if !kept && self.remote_objects.contains_key(key)? {
            self.staging_expiry
                .insert(key, &NEVER_EXPIRES.to_be_bytes()[..])?;
            self.staging_expiry.flush()?;
        }
        Ok(())
    }

    /// With `STAGING_RELEASE_EXPIRED` off this releases nothing. On, drop the staged bytes of a round
    /// whose attestation expired more than the release margin
    /// before `proven_clock`, the time of the newest proven block of the remote chain, and that no
    /// accepted input uses.
    ///
    /// The remote chain refuses an attestation once its block is stamped after `expiresAt`, so an
    /// input that used one sits in a block stamped no later than that. The ingest reads exactly the
    /// proven blocks, so once the proven chain has passed the expiry and the ingest has read it,
    /// bytes that are not kept (`keep_remote_object`) can never be needed. This is what frees the
    /// allowance of staged ciphertexts that were never cast, before their round ends.
    ///
    /// The clock and the logs come from separate calls, which a load-balanced node can answer from
    /// backends at different heights. The margin is how far a backend may lag on the logs without
    /// an accepted input being hidden behind an expiry.
    pub fn release_expired_remote_objects(
        &self,
        e3_id: U256,
        proven_clock: u64,
    ) -> anyhow::Result<usize> {
        let Some(remote) = self.remote.as_ref().filter(|remote| remote.release_expired) else {
            return Ok(0);
        };
        let _storage = lock(&self.storage);
        let margin = remote.release_margin_seconds;
        // `expires_at + margin < proven_clock`, without the sum overflowing.
        let released_before = proven_clock.saturating_sub(margin);
        let mut released = 0;
        for entry in self.staging_expiry.scan_prefix(e3_id.to_be_bytes::<32>()) {
            let (key, held) = entry?;
            if expiry_of(&held).is_none_or(|expires_at| expires_at >= released_before) {
                continue;
            }
            // The counter follows each removal, so a failure later in the loop leaves it exact.
            if let Some(object) = self.remote_objects.remove(&key)? {
                lock(&self.staged_bytes).remove(e3_id, object.len() as u64);
                released += 1;
            }
            self.staging_expiry.remove(&key)?;
        }
        if released > 0 {
            self.remote_objects.flush()?;
            self.staging_expiry.flush()?;
        }
        Ok(released)
    }

    /// Drop everything staged for a round whose inputs are no longer needed: the bytes, and the
    /// tags and census roots of its staging passes.
    pub fn release_remote_objects(&self, e3_id: U256) -> anyhow::Result<usize> {
        let _storage = lock(&self.storage);
        self.release_staging_passes(e3_id)?;
        let mut released = 0;
        for entry in self.remote_objects.scan_prefix(e3_id.to_be_bytes::<32>()) {
            let (key, object) = entry?;
            self.remote_objects.remove(key)?;
            // The counter follows each removal, so a failure later in the loop leaves it exact.
            lock(&self.staged_bytes).remove(e3_id, object.len() as u64);
            released += 1;
        }
        for entry in self.staging_expiry.scan_prefix(e3_id.to_be_bytes::<32>()) {
            self.staging_expiry.remove(entry?.0)?;
        }
        if released > 0 {
            self.remote_objects.flush()?;
        }
        self.staging_expiry.flush()?;
        Ok(released)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::data_availability::tests::test_service;
    use alloy::primitives::address;

    const PROGRAM: Address = address!("0x00000000000000000000000000000000000000a1");
    const OTHER: Address = address!("0x00000000000000000000000000000000000000b2");

    #[test]
    fn a_round_accepts_inputs_of_its_program_until_its_window_closes() {
        assert!(check_round_accepts(PROGRAM, PROGRAM, 100, 99).is_ok());
        assert_eq!(
            check_round_accepts(PROGRAM, PROGRAM, 100, 100)
                .unwrap_err()
                .0,
            "The input window has closed"
        );
        assert_eq!(
            check_round_accepts(OTHER, PROGRAM, 100, 1).unwrap_err().0,
            "The round belongs to another program"
        );
    }

    #[test]
    fn staged_bytes_are_found_by_round_and_hash_and_released_with_their_round() {
        let service = test_service(1024);
        let (one, two) = (U256::from(1), U256::from(2));
        let (bytes, other) = (b"ciphertext".as_slice(), b"another".as_slice());
        let hash = keccak256(bytes);

        service.admit_remote_object(one, hash, bytes, 100).unwrap();
        service
            .admit_remote_object(two, keccak256(other), other, 100)
            .unwrap();

        assert_eq!(
            service.remote_object(one, hash).unwrap().as_deref(),
            Some(bytes)
        );
        // The same hash in another round is not staged.
        assert_eq!(service.remote_object(two, hash).unwrap(), None);

        assert_eq!(service.release_remote_objects(one).unwrap(), 1);
        assert_eq!(service.remote_object(one, hash).unwrap(), None);
        assert_eq!(
            service
                .remote_object(two, keccak256(other))
                .unwrap()
                .as_deref(),
            Some(other)
        );
    }

    #[test]
    fn staged_bytes_are_bounded_and_a_repeat_costs_nothing() {
        let service = test_service(10);
        let round = U256::from(1);
        let bytes = b"12345678";
        let hash = keccak256(bytes);

        service
            .admit_remote_object(round, hash, bytes, 100)
            .unwrap();
        // The same statement again fits although the store is nearly full.
        service
            .admit_remote_object(round, hash, bytes, 100)
            .unwrap();
        // Other bytes do not.
        let other = b"abcdefgh";
        assert!(service
            .admit_remote_object(round, keccak256(other), other, 100)
            .is_err());
        assert_eq!(
            service.remote_object(round, keccak256(other)).unwrap(),
            None
        );
    }

    /// A full store is known before a pass is verified, and bytes already staged cost nothing again.
    #[test]
    fn capacity_is_checked_without_storing() {
        let service = test_service(10);
        let round = U256::from(1);
        let bytes = b"12345678";
        let hash = keccak256(bytes);

        service
            .ensure_remote_capacity(round, hash, bytes.len())
            .unwrap();
        assert_eq!(service.remote_object(round, hash).unwrap(), None);
        service
            .admit_remote_object(round, hash, bytes, 100)
            .unwrap();

        service
            .ensure_remote_capacity(round, hash, bytes.len())
            .unwrap();
        assert!(service
            .ensure_remote_capacity(round, keccak256(b"abcdefgh"), 8)
            .is_err());
    }

    /// A source that is never read.
    struct NoChain;

    #[async_trait::async_trait]
    impl RemoteInputSource for NoChain {
        async fn fetch_inputs(
            &self,
            _: U256,
            _: Option<&str>,
        ) -> eyre::Result<crisp_remote_input::InputPage> {
            unreachable!()
        }
        async fn census_roots(
            &self,
            _: U256,
            _: Option<&str>,
            _: bool,
        ) -> eyre::Result<crisp_remote_input::CensusRootPage> {
            unreachable!()
        }
        async fn latest_timestamp(&self) -> eyre::Result<u64> {
            unreachable!()
        }
    }

    /// A verifier that is never reached.
    struct Never;

    #[async_trait::async_trait]
    impl super::super::staging_pass::PassVerifier for Never {
        async fn verify(&self, _: &[u8], _: &[u8]) -> anyhow::Result<bool> {
            unreachable!()
        }
    }

    fn remote() -> RemoteInputs {
        RemoteInputs::for_test(
            Arc::new(NoChain),
            StagingPasses::new(Arc::new(Never), 16, 31_337, Address::ZERO),
        )
    }

    fn window(program: Address, input_end: u64, free_census: bool) -> RoundWindow {
        RoundWindow {
            program,
            input_end,
            free_census,
        }
    }

    /// The program and deadline of a round are read once; a closed window is refused from them.
    #[tokio::test]
    async fn a_closed_window_is_refused_from_the_cached_round() {
        let mut service = test_service(10);
        service.remote = Some(remote());
        let (open, closed, other) = (U256::from(1), U256::from(2), U256::from(3));
        let passes = &service.remote.as_ref().unwrap().passes;
        passes.cache_window(
            open,
            window(Address::ZERO, wall_clock_seconds() + 3600, false),
        );
        passes.cache_window(closed, window(Address::ZERO, 1, false));
        passes.cache_window(other, window(OTHER, wall_clock_seconds() + 3600, false));

        service.refuse_closed_window(open).await.unwrap();
        assert_eq!(
            input_rejection_message(&service.refuse_closed_window(closed).await.unwrap_err()),
            Some("The input window has closed")
        );
        assert_eq!(
            input_rejection_message(&service.refuse_closed_window(other).await.unwrap_err()),
            Some("The round belongs to another program")
        );
    }

    /// STG-1: a round that accepts mock documents has a census anyone can fill for free, so a
    /// server that was not told otherwise stages nothing for it, before any pass is checked.
    #[tokio::test]
    async fn a_mock_document_round_is_refused_unless_the_server_stages_for_them() {
        let (real, mock) = (U256::from(1), U256::from(2));
        let open_until = wall_clock_seconds() + 3600;
        let serve = |remote: RemoteInputs| {
            let mut service = test_service(10);
            let passes = &remote.passes;
            passes.cache_window(real, window(Address::ZERO, open_until, false));
            passes.cache_window(mock, window(Address::ZERO, open_until, true));
            service.remote = Some(remote);
            service
        };

        let strict = serve(remote().refusing_mock_rounds());
        strict.refuse_closed_window(real).await.unwrap();
        assert_eq!(
            input_rejection_message(&strict.refuse_closed_window(mock).await.unwrap_err()),
            Some(FREE_CENSUS_REFUSED)
        );

        let permissive = serve(remote());
        permissive.refuse_closed_window(real).await.unwrap();
        permissive.refuse_closed_window(mock).await.unwrap();
    }

    fn counted(service: &AvailabilityService) -> (u64, Vec<(U256, u64)>) {
        let staged = lock(&service.staged_bytes);
        let mut rounds: Vec<_> = staged
            .rounds
            .iter()
            .map(|(round, bytes)| (*round, *bytes))
            .collect();
        rounds.sort();
        (staged.total, rounds)
    }

    /// STG-3: the counters follow every insert and release, and agree with what the store holds.
    #[test]
    fn the_staged_byte_counters_follow_inserts_and_releases() {
        let service = test_service(1024);
        let (one, two) = (U256::from(1), U256::from(2));
        let stage = |round, bytes: &[u8]| {
            service
                .admit_remote_object(round, keccak256(bytes), bytes, 100)
                .unwrap()
        };

        stage(one, b"12345");
        stage(one, b"123456");
        stage(two, b"1234567");
        // The same bytes again are not counted twice.
        stage(one, b"12345");
        assert_eq!(counted(&service), (18, vec![(one, 11), (two, 7)]));

        service.release_remote_objects(one).unwrap();
        assert_eq!(counted(&service), (7, vec![(two, 7)]));

        // What a scan of the store finds is what the counters say.
        let scanned = StagedBytes::load(&service.remote_objects).unwrap();
        assert_eq!(scanned.total, 7);
        assert_eq!(scanned.round(two), 7);
        assert_eq!(scanned.round(one), 0);
    }

    /// The counters of a restarted server are read from the store once.
    #[test]
    fn the_counters_survive_a_restart_by_counting_the_store() {
        use crate::server::data_availability::tests::{
            default_relay, temporary_db, test_service_on,
        };
        let db = temporary_db();
        let first = test_service_on(&db, 20, default_relay());
        let round = U256::from(1);
        first
            .admit_remote_object(round, keccak256(b"12345678"), b"12345678", 100)
            .unwrap();

        let restarted = test_service_on(&db, 20, default_relay());
        assert_eq!(counted(&restarted), (8, vec![(round, 8)]));
        assert!(restarted
            .ensure_remote_capacity(round, keccak256(b"abcdefghijklm"), 13)
            .is_err());
        restarted
            .ensure_remote_capacity(round, keccak256(b"abcdefghijkl"), 12)
            .unwrap();
    }

    /// STG-1: one round cannot use more than its share of the allowance, and the other rounds keep theirs.
    #[test]
    fn a_round_is_held_to_its_share_of_the_allowance() {
        let mut service = test_service(1000);
        service.remote = Some(remote().with_round_max_bytes(10));
        let (greedy, other) = (U256::from(1), U256::from(2));

        service
            .admit_remote_object(greedy, keccak256(b"12345678"), b"12345678", 100)
            .unwrap();
        let error = service
            .admit_remote_object(greedy, keccak256(b"abcdefgh"), b"abcdefgh", 100)
            .unwrap_err();
        assert!(error.to_string().contains("quota"), "{error}");
        assert_eq!(
            service
                .remote_object(greedy, keccak256(b"abcdefgh"))
                .unwrap(),
            None
        );
        // Bytes already staged cost nothing again, and another round is unaffected.
        service
            .admit_remote_object(greedy, keccak256(b"12345678"), b"12345678", 100)
            .unwrap();
        service
            .admit_remote_object(other, keccak256(b"abcdefgh"), b"abcdefgh", 100)
            .unwrap();
    }

    /// STG-1: bytes whose attestation expired before the proven chain, and that no input uses, are
    /// released; the others stay.
    #[test]
    fn expired_unused_bytes_are_released_and_kept_ones_are_not() {
        let mut service = test_service(1024);
        service.remote = Some(remote().releasing_expired());
        assert!(service.releases_expired());
        let (round, other) = (U256::from(1), U256::from(2));
        let (expiring, extended, accepted) = (
            b"expiring".as_slice(),
            b"extended".as_slice(),
            b"accepted".as_slice(),
        );
        let stage = |round, bytes: &[u8], expires_at| {
            service
                .admit_remote_object(round, keccak256(bytes), bytes, expires_at)
                .unwrap()
        };
        stage(round, expiring, 100);
        stage(round, extended, 100);
        stage(round, accepted, 100);
        stage(other, expiring, 100);
        // A later attestation for the same bytes extends their life.
        stage(round, extended, 500);
        // The remote chain accepted an input that uses these.
        service
            .keep_remote_object(round, keccak256(accepted))
            .unwrap();
        // A repeat staging does not take the keep away.
        stage(round, accepted, 600);

        // The proven chain is still at the expiry, and a block stamped at it can use the attestation.
        assert_eq!(
            service.release_expired_remote_objects(round, 100).unwrap(),
            0
        );
        assert_eq!(
            service.release_expired_remote_objects(round, 101).unwrap(),
            1
        );
        assert_eq!(
            service.remote_object(round, keccak256(expiring)).unwrap(),
            None
        );
        assert!(service
            .remote_object(round, keccak256(extended))
            .unwrap()
            .is_some());
        assert!(service
            .remote_object(round, keccak256(accepted))
            .unwrap()
            .is_some());
        // Another round's bytes are its own.
        assert!(service
            .remote_object(other, keccak256(expiring))
            .unwrap()
            .is_some());
        assert_eq!(counted(&service).0, 8 * 3);

        assert_eq!(
            service
                .release_expired_remote_objects(round, 10_000)
                .unwrap(),
            1
        );
        assert!(service
            .remote_object(round, keccak256(extended))
            .unwrap()
            .is_none());
        assert!(service
            .remote_object(round, keccak256(accepted))
            .unwrap()
            .is_some());
        assert_eq!(counted(&service), (16, vec![(round, 8), (other, 8)]));

        // The round's end still takes everything.
        assert_eq!(service.release_remote_objects(round).unwrap(), 1);
        assert_eq!(counted(&service), (8, vec![(other, 8)]));
    }

    /// Off, which is the default, staged bytes stay until their round ends, whatever clock the ingest
    /// read: the sweep is an opt-in, because it trusts log coverage that a load-balanced node does not give.
    #[test]
    fn expired_bytes_are_kept_until_the_round_ends_unless_the_release_is_on() {
        let mut service = test_service(1024);
        service.remote = Some(remote());
        assert!(!service.releases_expired());
        let round = U256::from(1);
        service
            .admit_remote_object(round, keccak256(b"expired"), b"expired", 100)
            .unwrap();

        assert_eq!(
            service
                .release_expired_remote_objects(round, u64::MAX)
                .unwrap(),
            0
        );
        assert!(service
            .remote_object(round, keccak256(b"expired"))
            .unwrap()
            .is_some());
        assert_eq!(counted(&service).0, 7);

        // The round's end, and its quota, are what bound the bytes.
        assert_eq!(service.release_remote_objects(round).unwrap(), 1);
        assert_eq!(counted(&service).0, 0);

        // A server that serves no remote program has nothing to release.
        assert!(!test_service(1024).releases_expired());
    }

    /// The release waits for the margin past the expiry, so a clock that ran ahead of the logs by less
    /// than the margin cannot release the bytes of an input that was accepted.
    #[test]
    fn expired_bytes_are_released_only_after_the_margin() {
        let mut service = test_service(1024);
        service.remote = Some(remote().releasing_expired().with_release_margin(100));
        let round = U256::from(1);
        service
            .admit_remote_object(round, keccak256(b"expired"), b"expired", 1_000)
            .unwrap();

        // Expired at 1000: at 1100 the margin has not passed, one second later it has.
        assert_eq!(
            service
                .release_expired_remote_objects(round, 1_100)
                .unwrap(),
            0
        );
        assert!(service
            .remote_object(round, keccak256(b"expired"))
            .unwrap()
            .is_some());
        // A clock before the margin cannot underflow into releasing everything.
        assert_eq!(
            service.release_expired_remote_objects(round, 50).unwrap(),
            0
        );
        assert_eq!(
            service
                .release_expired_remote_objects(round, 1_101)
                .unwrap(),
            1
        );
        assert_eq!(
            service.remote_object(round, keccak256(b"expired")).unwrap(),
            None
        );
    }

    /// Bytes that an earlier version staged have no expiry record: they stay until their round ends.
    #[test]
    fn bytes_without_an_expiry_record_are_kept() {
        let service = test_service(1024);
        let round = U256::from(1);
        service
            .remote_objects
            .insert(staging_key(round, keccak256(b"legacy")), &b"legacy"[..])
            .unwrap();

        assert_eq!(
            service
                .release_expired_remote_objects(round, u64::MAX)
                .unwrap(),
            0
        );
        assert!(service
            .remote_object(round, keccak256(b"legacy"))
            .unwrap()
            .is_some());
    }

    /// A staged secure-size ciphertext is a file of its own under `blobs/` (past sled's inline
    /// threshold), which `Tree::flush` does not sync; the file is synced before the attestation is
    /// signed, and files already synced are not synced again.
    #[test]
    fn a_staged_ciphertext_file_is_synced_before_the_attestation_is_signed() {
        use crate::server::data_availability::tests::{default_relay, test_service_on};
        let dir =
            std::env::temp_dir().join(format!("crisp-staged-blob-{:016x}", rand::random::<u64>()));
        let db = sled::Config::new().path(&dir).open().unwrap();
        let service = test_service_on(&db, 1 << 30, default_relay()).with_database_dir(&dir);
        let blobs = || {
            std::fs::read_dir(dir.join("blobs"))
                .map(|entries| entries.count())
                .unwrap_or(0)
        };
        let before = blobs();
        let bytes = vec![0x5a; 368_666];
        service
            .admit_remote_object(U256::from(1), keccak256(&bytes), &bytes, 100)
            .unwrap();
        assert!(blobs() > before, "the ciphertext is a file of its own");
        // The file is there to be synced (a margin of a couple of seconds is looked at again).
        assert!(service.make_staged_durable().unwrap() >= 1);
        // The same bytes again need no new file and no sync error.
        service
            .admit_remote_object(U256::from(1), keccak256(&bytes), &bytes, 200)
            .unwrap();
        drop(service);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A release that lands while the bytes are being put on the disk removes them and their
    /// expiry: the admission then refuses to go on, so no attestation is signed for bytes that are
    /// gone.
    #[test]
    fn a_release_during_the_sync_stops_the_attestation_for_deleted_bytes() {
        use crate::server::data_availability::tests::{default_relay, test_service_on};
        let db = sled::Config::new().temporary(true).open().unwrap();
        let service = test_service_on(&db, 1 << 30, default_relay());
        let round = U256::from(3);
        let bytes = vec![0x42; 5_000];
        let hash = keccak256(&bytes);
        let key = staging_key(round, hash);

        // The first part of the admission is done; the sync is about to start.
        service
            .store_remote_object(round, hash, &bytes, 100)
            .unwrap();
        assert!(service.remote_object(round, hash).unwrap().is_some());
        // The round's cleanup lands in the window.
        assert_eq!(service.release_remote_objects(round).unwrap(), 1);
        let refused = service.confirm_staged(key).unwrap_err();
        assert!(refused.to_string().contains("released"), "{refused}");
        // Nothing of the staged bytes or their expiry is left behind.
        assert!(service.remote_object(round, hash).unwrap().is_none());
        assert!(service.staging_expiry.get(key).unwrap().is_none());

        // Without a release the same two steps admit the object, and its expiry is kept.
        service
            .store_remote_object(round, hash, &bytes, 100)
            .unwrap();
        service.confirm_staged(key).unwrap();
        assert!(service.staging_expiry.get(key).unwrap().is_some());
    }
}
