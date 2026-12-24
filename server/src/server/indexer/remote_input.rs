// SPDX-License-Identifier: LGPL-3.0-only

//! Rounds whose inputs are accepted on a remote chain (`PROGRAM_KIND=aztec`, `aztec-votes`, `aztec-list` or `aztec-gated`).
//!
//! The L1 round of such a program holds no inputs. The remote contract accepts them, and the server
//! learns them from the remote chain's public logs, in the shape the L1 `InputCommitted` handler
//! stores. The L1 program then receives the root of the remote input tree, and its
//! `InputRootSubmitted` event, not a deadline, starts the computation.

use super::*;
use crate::config::ProgramKind;
use alloy_primitives::B256;
use crisp_remote_input::{
    readiness, CensusRootPage, InputPage, Readiness, RemoteInput, RemoteInputSource,
};
use e3_compute_provider::{ComputeInput, FHEInputs, PublishedData};
use e3_user_program::policy::crisp;
use fhe::bfv::BfvParameters;
use serde::{Deserialize, Serialize};
use std::{str::FromStr, time::Instant};

const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// A failed computation is retried no sooner than this. The L1 path retries at fixed offsets from
/// its deadline, and a remote round has none.
const COMPUTE_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// A recovery of an accepted input's bytes from Avail is tried no sooner than this after the last.
const RECOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(300);

/// How often the Interfold stage of a round is read.
const LIVENESS_INTERVAL: Duration = Duration::from_secs(60);

/// Where the ingest of a round resumes, an opaque position of the remote source.
const CURSOR_KEY_PREFIX: &str = "_remote:cursor:";
/// The `InputRootSubmitted` record of a round.
const ROOT_KEY_PREFIX: &str = "_remote:root:";

/// What the L1 program committed to for a round: the root and how many inputs it covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SubmittedRoot {
    input_root: String,
    num_inputs: u64,
}

/// The custom parameters of a remote-program round: `abi.encode(numOptions, credits, minAge,
/// allowMockDocuments, nationalityMode, countries, nationalityCommitment)`. The L1 program
/// validates all of it, and the remote contract enforces the age, the documents and the
/// nationality rule. The server reads the number of options and the credits.
type RemoteCustomParams = (
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Bool,
    sol_data::Uint<8>,
    sol_data::Array<sol_data::String>,
    sol_data::Uint<256>,
);

fn round_params(custom_params: &[u8]) -> eyre::Result<CustomParams> {
    // `abi.encode` of the words, not of one tuple: no offset word leads the data.
    let (num_options, credits, ..) =
        <RemoteCustomParams as SolType>::abi_decode_params(custom_params)
            .context("Failed to decode custom params from E3 event")?;
    Ok(onchain_round(num_options, credits))
}

/// A round whose voters prove their eligibility on the remote chain and have the same credits.
fn onchain_round(num_options: U256, credits: U256) -> CustomParams {
    CustomParams {
        // There is no token: the voter's credits are the same constant for everyone, and the
        // eligibility is proved on the remote chain.
        token_address: Address::ZERO.to_string(),
        balance_threshold: "0".to_string(),
        num_options: num_options.to_string(),
        credit_mode: CreditMode::Constant,
        credits: Some(credits.to_string()),
        // The server holds no census. `Onchain` is the mode whose electorate the server does not
        // list or prove, and no census is discovered or published for a remote round.
        census_mode: CensusMode::Onchain,
        voting_power_divisor: "0".to_string(),
    }
}

/// Whether a round of `PROGRAM_KIND=aztec` was requested with `allowMockDocuments`: it then takes
/// registrations that carry no real passport, so anyone can build its census for free. The remote
/// contract enforces the flag; the server reads it to decide whether to spend storage on the round.
pub(in crate::server) fn allows_mock_documents(custom_params: &[u8]) -> eyre::Result<bool> {
    let (_, _, _, allow_mock_documents, ..) =
        <RemoteCustomParams as SolType>::abi_decode_params(custom_params)
            .context("Failed to decode custom params from E3 event")?;
    Ok(allow_mock_documents)
}

/// The rules a registration of a `PROGRAM_KIND=aztec` round proves, read from its custom parameters:
/// what the fee ticket issuer holds a registration proof to.
pub(in crate::server) fn round_rules(
    custom_params: &[u8],
) -> eyre::Result<crate::server::fee_ticket::RoundRules> {
    let (_, _, min_age, allow_mock_documents, nationality_mode, _, nationality_commitment) =
        <RemoteCustomParams as SolType>::abi_decode_params(custom_params)
            .context("Failed to decode custom params from E3 event")?;
    Ok(crate::server::fee_ticket::RoundRules {
        min_age: u8::try_from(min_age).context("The minimum age of the round is not a byte")?,
        nationality_mode,
        nationality_commitment,
        allow_mock_documents,
    })
}

/// The custom parameters of a votes round (`PROGRAM_KIND=aztec-votes`) are `CRISPProgram`'s seven
/// flat words: `abi.encode(token, minVotingPower, numOptions, creditMode, credits, censusMode,
/// requestedDivisor)`. The L1 program accepts only CUSTOM credits with the ONCHAIN census.
type VotesCustomParams = (
    sol_data::Address,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Uint<256>,
);

fn votes_round_params(custom_params: &[u8]) -> eyre::Result<CustomParams> {
    let (token, min_voting_power, num_options, _, _, _, divisor) =
        <VotesCustomParams as SolType>::abi_decode_params(custom_params)
            .context("Failed to decode custom params from E3 event")?;
    Ok(CustomParams {
        token_address: token.to_string(),
        balance_threshold: min_voting_power.to_string(),
        num_options: num_options.to_string(),
        // The program weighs a ballot by the slot's voting power over the round's divisor, and
        // reads each slot's power itself: the server lists nobody as the electorate.
        credit_mode: CreditMode::Custom,
        credits: None,
        census_mode: CensusMode::Onchain,
        voting_power_divisor: divisor.to_string(),
    })
}

/// The custom parameters of a voter-list round (`PROGRAM_KIND=aztec-list`): `abi.encode(numOptions,
/// censusRoot)`. Every address on the list has one vote.
type ListCustomParams = (sol_data::Uint<256>, sol_data::Uint<256>);

fn list_round_params(custom_params: &[u8]) -> eyre::Result<CustomParams> {
    let (num_options, _) = <ListCustomParams as SolType>::abi_decode_params(custom_params)
        .context("Failed to decode custom params from E3 event")?;
    Ok(CustomParams {
        token_address: Address::ZERO.to_string(),
        balance_threshold: "0".to_string(),
        num_options: num_options.to_string(),
        credit_mode: CreditMode::Constant,
        credits: Some("1".to_string()),
        // The requester publishes the list and the remote contract holds its root: the server
        // neither lists nor proves the electorate.
        census_mode: CensusMode::Onchain,
        voting_power_divisor: "0".to_string(),
    })
}

/// The custom parameters of a round with gates (`PROGRAM_KIND=aztec-gated`): `abi.encode(numOptions,
/// credits, gates)`, each gate being `(contractAddress, selector, config, data)`.
type GatedCustomParams = (
    sol_data::Uint<256>,
    sol_data::Uint<256>,
    sol_data::Array<(
        sol_data::FixedBytes<32>,
        sol_data::Uint<32>,
        sol_data::FixedBytes<32>,
        sol_data::Bytes,
    )>,
);

/// The Aztec addresses of a round's gates.
pub(in crate::server) fn round_gates(custom_params: &[u8]) -> eyre::Result<Vec<B256>> {
    let (_, _, gates) = <GatedCustomParams as SolType>::abi_decode_params(custom_params)
        .context("Failed to decode custom params from E3 event")?;
    Ok(gates.into_iter().map(|(address, ..)| address).collect())
}

fn gated_round_params(custom_params: &[u8]) -> eyre::Result<CustomParams> {
    let (num_options, credits, _) =
        <GatedCustomParams as SolType>::abi_decode_params(custom_params)
            .context("Failed to decode custom params from E3 event")?;
    Ok(onchain_round(num_options, credits))
}

/// The custom parameters of a round with the given gates.
#[cfg(test)]
pub(in crate::server) fn gated_params(gates: &[B256]) -> Vec<u8> {
    let gates: Vec<_> = gates
        .iter()
        .map(|gate| {
            (
                *gate,
                7u32,
                B256::repeat_byte(3),
                alloy_primitives::Bytes::from(vec![1]),
            )
        })
        .collect();
    <GatedCustomParams as SolType>::abi_encode_params(&(U256::from(3), U256::from(1), gates))
}

/// Record a round requested for the remote program.
pub(super) async fn handle_e3_requested<S: DataStore>(
    event: E3Requested,
    ctx: Arc<IndexerContext<S, ReadWrite>>,
) -> eyre::Result<()> {
    let e3_id = event.e3Id.to_string();
    let store = ctx.store();
    let mut repo = CrispE3Repository::new(store.clone(), &e3_id);
    let contract = ctx.contract();

    // 0xcd6f4a4f = E3DoesNotExist()
    let e3 = call_with_retry_attempts("get_e3", &["0xcd6f4a4f"], E3_VISIBLE_ATTEMPTS, || async {
        within(READ_TIMEOUT, contract.get_e3(event.e3Id))
            .await
            .map_err(|error| anyhow::anyhow!("{error:#}"))
    })
    .await
    .map_err(report)?;

    let custom_params = match CONFIG.program_kind {
        ProgramKind::AztecVotes => votes_round_params(&event.e3.customParams)?,
        ProgramKind::AztecList => list_round_params(&event.e3.customParams)?,
        ProgramKind::AztecGated => gated_round_params(&event.e3.customParams)?,
        ProgramKind::Aztec | ProgramKind::Crisp => round_params(&event.e3.customParams)?,
    };
    let input_deadline = e3.inputWindow[1].saturating_to::<u64>();
    let request_time = event.e3.requestBlock.saturating_to::<u64>();

    repo.initialize_round(
        custom_params,
        event.e3.e3Program,
        e3.requester.to_string(),
        input_deadline,
        input_deadline,
        request_time.saturating_sub(1),
    )
    .await?;
    // A mask is written to another slot, so a client of a votes round needs the holders of voting
    // power to draw targets from. The retry pass discovers them, as it does for an L1 round that
    // registered without its census: it reads the divisor and the snapshot that the program
    // stored, which `CRISPAztecVotesProgram` serves with the getters of `CRISPProgram`, and
    // replaces the snapshot recorded above. A ZKPassport round has no token and no masks.
    let owes_discovery = CONFIG.is_aztec_votes();
    if owes_discovery {
        repo.set_discovery_pending(true).await?;
    }
    CurrentRoundRepository::new(store)
        .record_round(&e3_id)
        .await?;
    // Only after `record_round`: the retry task sleeps when it finds nothing owed.
    if owes_discovery {
        DISCOVERY_OWED.notify_one();
    }

    // The committee key may have been indexed while this handler ran.
    activate_round_if_ready(&e3_id, &ctx).await?;
    Ok(())
}

/// Record the input root of a round and compute it if every input is already indexed.
pub(super) async fn handle_input_root_submitted<S: DataStore>(
    event: InputRootSubmitted,
    ctx: Arc<IndexerContext<S, ReadWrite>>,
    availability: Arc<AvailabilityService>,
) -> eyre::Result<()> {
    let e3_id = event.e3Id.to_string();
    let num_inputs = u64::try_from(event.numInputs).map_err(|_| {
        eyre!(
            "[e3_id={e3_id}] numInputs {} does not fit in u64",
            event.numInputs
        )
    })?;
    info!(
        "[e3_id={e3_id}] InputRootSubmitted: root {} over {num_inputs} input(s)",
        event.inputRoot
    );
    let store = ctx.store();
    record_input_root(
        store.clone(),
        &e3_id,
        &SubmittedRoot {
            input_root: event.inputRoot.to_string(),
            num_inputs,
        },
    )
    .await?;
    note_cover_root(
        &availability,
        &e3_id,
        &SubmittedRoot {
            input_root: event.inputRoot.to_string(),
            num_inputs,
        },
    )?;
    compute_if_ready(&e3_id, store, &availability).await
}

/// Tell the availability cover which root and count L1 holds for a round. Idempotent: a different
/// pair replaces the cover, which is never kept for another root.
fn note_cover_root(
    availability: &AvailabilityService,
    e3_id: &str,
    root: &SubmittedRoot,
) -> eyre::Result<()> {
    if !availability.covers_rounds() {
        return Ok(());
    }
    let input_root = U256::from_str(&root.input_root).map_err(|error| {
        eyre!(
            "the stored input root {} is invalid: {error}",
            root.input_root
        )
    })?;
    availability
        .note_input_root(
            e3_id_to_u256(e3_id).map_err(report)?,
            input_root.to_be_bytes(),
            root.num_inputs,
        )
        .map_err(report)
}

async fn record_input_root<S: DataStore>(
    mut store: SharedStore<S>,
    e3_id: &str,
    root: &SubmittedRoot,
) -> eyre::Result<()> {
    let key = format!("{ROOT_KEY_PREFIX}{e3_id}");
    store
        .insert(&key, root)
        .await
        .map_err(|error| eyre!("Could not store the input root at '{key}': {error}"))
}

async fn submitted_root<S: DataStore>(
    store: &SharedStore<S>,
    e3_id: &str,
) -> eyre::Result<Option<SubmittedRoot>> {
    let key = format!("{ROOT_KEY_PREFIX}{e3_id}");
    store
        .get(&key)
        .await
        .map_err(|error| eyre!("Could not read the input root at '{key}': {error}"))
}

/// What the indexed inputs of a round say about computing it.
#[derive(Debug, PartialEq, Eq)]
enum ComputeGate {
    /// The round has no recorded root, is not waiting for computation, or lacks inputs.
    NotYet,
    Go,
}

/// Decide from the root record and the indexed count. An index that holds more inputs than the root
/// counts is an error: waiting does not repair it.
fn compute_gate(
    root: Option<&SubmittedRoot>,
    status: &str,
    indexed: usize,
) -> eyre::Result<ComputeGate> {
    let Some(root) = root else {
        return Ok(ComputeGate::NotYet);
    };
    if !matches!(status, ACTIVE | EXPIRED) {
        return Ok(ComputeGate::NotYet);
    }
    match readiness(indexed, root.num_inputs) {
        Readiness::Ready => Ok(ComputeGate::Go),
        Readiness::Waiting { .. } => Ok(ComputeGate::NotYet),
        Readiness::Inconsistent { indexed, expected } => bail!(
            "the index holds {indexed} input(s), but the L1 root covers {expected}; refusing to \
             compute while the counts differ"
        ),
    }
}

/// The root of the input tree over `snapshot`, built as the Secure Process builds it: a leaf per
/// input, `sha256(keccak256(ciphertext) || commitment || slot || parent) mod p`, in a zk-kit lazy
/// IMT with circom Poseidon and a depth that follows the leaf count. It is the root `CRISPProgram`
/// accumulates, and the one the remote contract closes the round with.
fn rebuild_input_root(e3_params: &[u8], snapshot: &InputSnapshot) -> eyre::Result<U256> {
    let published = snapshot
        .slots
        .iter()
        .zip(&snapshot.parents)
        .zip(&snapshot.commitments)
        .map(|((slot, parent), commitment)| {
            eyre::ensure!(
                *parent < 1 << 40,
                "parent index {parent} is wider than 40 bits"
            );
            // `abi.encodePacked(address, uint40)`, the metadata `CRISPProgram` publishes.
            let mut metadata = slot.to_vec();
            metadata.extend_from_slice(&parent.to_be_bytes()[3..]);
            Ok(PublishedData {
                commitment: Some(*commitment),
                metadata,
            })
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    // The Secure Process also commits to the output ciphertext, so the processor is the program's
    // own: any other would have to build a valid ciphertext too. The root itself comes from the
    // published inputs alone.
    let result = ComputeInput {
        fhe_inputs: FHEInputs {
            ciphertexts: snapshot.ciphertexts.clone(),
            params: e3_params.to_vec(),
        },
        published,
    }
    .process(e3_user_program::fhe_processor, crisp())
    .map_err(|error| eyre!("could not rebuild the input root: {error}"))?;
    eyre::ensure!(
        result.merkle_root.len() <= 32,
        "the rebuilt input root is wider than a word"
    );
    Ok(U256::from_be_slice(&result.merkle_root))
}

/// Refuse a snapshot whose tree is not the one `root` closed, and hand the snapshot back. A round
/// with no input has no tree.
async fn verify_input_root(
    e3_params: Vec<u8>,
    snapshot: InputSnapshot,
    root: &SubmittedRoot,
) -> eyre::Result<InputSnapshot> {
    if snapshot.ciphertexts.is_empty() {
        return Ok(snapshot);
    }
    let expected = U256::from_str(&root.input_root).map_err(|error| {
        eyre!(
            "the stored input root {} is invalid: {error}",
            root.input_root
        )
    })?;
    // Hashing every leaf and recomputing every commitment is CPU work over the whole round.
    let (rebuilt, snapshot) = tokio::task::spawn_blocking(move || {
        rebuild_input_root(&e3_params, &snapshot).map(|rebuilt| (rebuilt, snapshot))
    })
    .await
    .map_err(|error| eyre!("the input root rebuild did not finish: {error}"))??;
    eyre::ensure!(
        rebuilt == expected,
        "the indexed inputs build input root {rebuilt}, but L1 holds {expected}; refusing to \
         compute a round whose inputs are not the ones the remote chain closed"
    );
    Ok(snapshot)
}

/// Compute a round once the L1 program has the root of its inputs and the server holds every one.
///
/// The L1 contract is the authority on the count, as in the deadline pass: starting short would
/// tally a subset and derive a root the contract rejects.
///
/// A round is also held until every accepted input is posted to Avail: the result of a tally over
/// a ciphertext that Avail does not hold cannot be checked by anyone else. The poll retries it.
async fn compute_if_ready<S: DataStore>(
    e3_id: &str,
    store: SharedStore<S>,
    availability: &AvailabilityService,
) -> eyre::Result<()> {
    let root = submitted_root(&store, e3_id).await?;
    if let Some(root) = &root {
        // A root recorded before the cover existed (or before a restart) reaches it here.
        note_cover_root(availability, e3_id, root)?;
    }
    let mut repo = CrispE3Repository::new(store, e3_id);
    let Some(round) = repo.try_get_crisp().await? else {
        return Ok(());
    };
    let e3_value = e3_id_to_u256(e3_id).map_err(report)?;
    // The program server's output is held already (the round was submitted again, or a callback
    // arrived while it waited): nothing to compute, whatever the status says.
    if availability.compute_output_received(e3_value) {
        return Ok(());
    }
    // This round was found too large for the hand-off a moment ago: reading it again finds the same.
    if crate::server::program_server_request::too_large_recently(e3_id) {
        return Ok(());
    }
    // The record is a cheap count; the snapshot below reads every ciphertext.
    if compute_gate(root.as_ref(), &round.status, round.input_commitments.len())?
        == ComputeGate::NotYet
    {
        return Ok(());
    }
    let root = root.expect("a gate that passes has a root");
    let unposted = availability
        .unposted_inputs(e3_value, root.num_inputs)
        .map_err(report)?;
    if unposted > 0 && !availability.gate_released(e3_value) {
        info!("[e3_id={e3_id}] Holding the computation: {unposted} accepted input(s) are not on Avail yet");
        return Ok(());
    }
    let snapshot = repo.get_input_snapshot().await?;
    if compute_gate(Some(&root), &round.status, snapshot.ciphertexts.len())? == ComputeGate::NotYet
    {
        return Ok(());
    }

    // The inputs are the ones the root commits to, not merely as many. A reorg of the remote chain
    // or a wrong ciphertext would otherwise cost a full compute and an L1 `verify` revert.
    let e3 = repo.get_e3().await?;
    let snapshot = verify_input_root(e3.e3_params.clone(), snapshot, &root).await?;

    // Atomic, like the deadline pass: only one of the handler and the poller proceeds, and a
    // round that already moved on is left alone.
    if !repo.try_mark_expired().await? {
        return Ok(());
    }
    let voter_count = repo.get_vote_count().await?;
    let resubmission = lock_resubmitting().contains(e3_id);
    let outcome = compute_snapshot(&mut repo, e3_id, e3, voter_count, snapshot, resubmission).await;
    if outcome.is_ok()
        && matches!(
            repo.get_status().await.as_deref(),
            Ok(PUBLISHING_CIPHERTEXT)
        )
    {
        lock_resubmitting().remove(e3_id);
    }
    outcome
}

/// How soon a resubmission that met a busy program server is tried again: the server is computing
/// something (this round, or another), and asking again in half an hour costs nothing, where the
/// full retry interval would leave a lost proof waiting for another day.
const BUSY_BACKOFF: Duration = Duration::from_secs(30 * 60);

fn busy_rounds() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
    static ROUNDS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    ROUNDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Note that a resubmission of the round met a busy program server.
pub(super) fn note_program_server_busy(e3_id: &str) {
    busy_rounds().insert(e3_id.to_owned());
}

/// The instant to count a round's retry interval from, so that it is due in `BUSY_BACKOFF`.
fn since_after_busy(now: Instant, retry: Duration) -> Instant {
    now.checked_sub(retry.saturating_sub(BUSY_BACKOFF))
        .unwrap_or(now)
}

/// Rounds whose stalled computation was reset for another submission: a program server that answers
/// 429 to one of them is still computing it.
fn lock_resubmitting() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
    static ROUNDS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    ROUNDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What one ingest pass of a round did.
#[derive(Debug, Default, PartialEq, Eq)]
struct Ingested {
    stored: usize,
    /// The first input the server cannot store because it holds no bytes for it.
    missing: Option<(u64, B256)>,
    /// The clock of the proven block the last page was read through: every input committed in a
    /// block stamped at or before it is stored or `missing`.
    read_through: Option<u64>,
}

/// Store the inputs the remote chain accepted for a round, with the bytes this server staged.
///
/// An input whose bytes the server does not hold stops the pass: the cursor stays before it, so
/// the next pass retries once the bytes are staged. An input the voter committed through another
/// server's attestation cannot be stored here, and the round cannot be computed without it.
async fn ingest_inputs<S, F>(
    mut store: SharedStore<S>,
    e3_id: &str,
    params: &BfvParameters,
    source: &dyn RemoteInputSource,
    staged: F,
) -> eyre::Result<Ingested>
where
    S: DataStore,
    F: Fn(&RemoteInput) -> eyre::Result<Option<Vec<u8>>>,
{
    let e3_value = e3_id_to_u256(e3_id).map_err(report)?;
    let cursor_key = format!("{CURSOR_KEY_PREFIX}{e3_id}");
    let mut cursor: Option<String> = store
        .get(&cursor_key)
        .await
        .map_err(|error| eyre!("Could not read the ingest cursor at '{cursor_key}': {error}"))?;
    let mut repo = CrispE3Repository::new(store.clone(), e3_id);
    let mut outcome = Ingested::default();
    let mut first_page = true;

    loop {
        let page = source.fetch_inputs(e3_value, cursor.as_deref()).await?;
        // A pass has read the chain through the oldest block any of its pages read: a page served by
        // a backend that lags can end the pass before logs that a later page would have shown.
        outcome.read_through = if first_page {
            page.proven_timestamp
        } else {
            outcome
                .read_through
                .zip(page.proven_timestamp)
                .map(|(held, page)| held.min(page))
        };
        first_page = false;
        let mut last_stored: Option<&str> = None;
        for input in &page.inputs {
            let Some(ciphertext) = staged(input)? else {
                outcome.missing = Some((input.index, input.ciphertext_hash));
                break;
            };
            repo.insert_ciphertext_input(
                ciphertext,
                input.index,
                input.commitment.0,
                input.slot.into(),
                input.parent_index_plus_one,
                params,
            )
            .await?;
            outcome.stored += 1;
            last_stored = Some(&input.cursor);
        }

        // Past the page only when every input of it is stored; otherwise past the last stored one.
        let resume = if outcome.missing.is_some() {
            last_stored.map(str::to_owned)
        } else {
            page.scanned_to.clone()
        };
        if let Some(resume) = resume {
            store
                .insert(&cursor_key, &resume)
                .await
                .map_err(|error| eyre!("Could not store the ingest cursor: {error}"))?;
            cursor = Some(resume);
        }
        if outcome.missing.is_some() || !page.more {
            return Ok(outcome);
        }
    }
}

/// A source that keeps the leaf preimage of every proven input it returns, so that the posting and
/// the availability proof know the round's inputs whatever the ingest could store.
struct RecordingSource<'a> {
    inner: &'a dyn RemoteInputSource,
    availability: &'a AvailabilityService,
}

#[async_trait::async_trait]
impl RemoteInputSource for RecordingSource<'_> {
    async fn fetch_inputs(&self, e3_id: U256, after: Option<&str>) -> eyre::Result<InputPage> {
        let page = self.inner.fetch_inputs(e3_id, after).await?;
        for input in &page.inputs {
            self.availability
                .record_remote_leaf(input)
                .map_err(report)?;
        }
        // Every proven log before this position is a leaf record now.
        // An empty page scanned nothing new, so the position it resumed from still holds.
        if let Some(scanned_to) = page.scanned_to.as_deref().or(after) {
            self.availability.note_proven_scan(e3_id, scanned_to);
        }
        Ok(page)
    }

    async fn fetch_unproven_inputs(
        &self,
        e3_id: U256,
        after: Option<&str>,
    ) -> eyre::Result<InputPage> {
        self.inner.fetch_unproven_inputs(e3_id, after).await
    }

    async fn census_roots(
        &self,
        e3_id: U256,
        after: Option<&str>,
        proven_only: bool,
    ) -> eyre::Result<CensusRootPage> {
        self.inner.census_roots(e3_id, after, proven_only).await
    }

    async fn latest_timestamp(&self) -> eyre::Result<u64> {
        self.inner.latest_timestamp().await
    }
}

/// Record the leaves of inputs this server ingested before it recorded them. The ingest does not
/// read an input again once it stored it, so a round that was in flight at the upgrade would
/// otherwise have fewer leaf records than inputs and be held by the posting gate for good.
async fn backfill_leaves<S: DataStore>(
    e3_id: &str,
    store: SharedStore<S>,
    availability: &AvailabilityService,
) -> eyre::Result<()> {
    // Only a backend that posts has a gate to feed: read nothing for the others.
    if !availability.posts_inputs_to_avail() {
        return Ok(());
    }
    let e3_value = e3_id_to_u256(e3_id).map_err(report)?;
    let repo = CrispE3Repository::new(store, e3_id);
    let Some(round) = repo.try_get_crisp().await? else {
        return Ok(());
    };
    if !availability
        .leaves_lag(e3_value, round.input_commitments.len())
        .map_err(report)?
    {
        return Ok(());
    }
    let snapshot = repo.get_input_snapshot().await?;
    let added = availability
        .backfill_remote_leaves(e3_value, &snapshot)
        .map_err(report)?;
    info!("[e3_id={e3_id}] Recorded {added} input leaf(s) ingested before the posting records existed");
    Ok(())
}

async fn ingest_round<S: DataStore>(
    e3_id: &str,
    store: SharedStore<S>,
    availability: &AvailabilityService,
    source: &dyn RemoteInputSource,
) -> eyre::Result<Ingested> {
    let source = RecordingSource {
        inner: source,
        availability,
    };
    let source = &source;
    backfill_leaves(e3_id, store.clone(), availability).await?;
    let e3_value = e3_id_to_u256(e3_id).map_err(report)?;
    let e3 = CrispE3Repository::new(store.clone(), e3_id)
        .get_e3()
        .await?;
    let params = decode_bfv_params_arc(&e3.e3_params)?;
    ingest_inputs(store, e3_id, &params, source, |input| {
        let bytes = availability
            .remote_object(e3_value, input.ciphertext_hash)
            .map_err(report)?;
        if bytes.is_some() {
            // The remote chain accepted this input, so its bytes no longer depend on the
            // attestation that was signed for them.
            availability
                .keep_remote_object(e3_value, input.ciphertext_hash)
                .map_err(report)?;
        }
        Ok(bytes)
    })
    .await
}

/// Whether the Interfold stage ends the round's inputs, or the compute deadline passed with no
/// output published. The remote inputs and their staged bytes serve nobody after that.
///
/// Interfold sets `computeDeadline` when the committee key is published, so it reads zero while the
/// round is still being set up: that is not a deadline that has passed.
fn is_over(stage: &E3Stage, compute_deadline: u64, now: u64) -> bool {
    stage_ends_input_retrieval(stage)
        || (compute_deadline != 0
            && now >= compute_deadline
            && !matches!(stage, E3Stage::CiphertextReady | E3Stage::Complete))
}

async fn round_is_over(interfold: &InterfoldContract<ReadOnly>, e3_id: &str) -> eyre::Result<bool> {
    let e3_id = e3_id_to_u256(e3_id).map_err(report)?;
    let stage = within(READ_TIMEOUT, interfold.get_e3_stage(e3_id)).await?;
    if stage_ends_input_retrieval(&stage) {
        return Ok(true);
    }
    let deadlines = within(READ_TIMEOUT, interfold.get_deadlines(e3_id)).await?;
    let now = rpc::latest_timestamp(rpc::provider().await?).await?;
    Ok(is_over(
        &stage,
        deadlines.computeDeadline.saturating_to::<u64>(),
        now,
    ))
}

/// Ingest the inputs of every unfinished remote round and compute those whose root has arrived.
///
/// Polls: the remote chain is read over HTTP, so there is no event to wait on.
pub(super) async fn run_ingest<S: DataStore>(
    store: SharedStore<S>,
    availability: Arc<AvailabilityService>,
) -> eyre::Result<()> {
    let source = availability
        .remote_source()
        .ok_or_else(|| eyre!("PROGRAM_KIND has no remote input source"))?;
    // A round that is over is not read again until a restart.
    let mut done = std::collections::HashSet::<String>::new();
    let mut last_compute = HashMap::<String, Instant>::new();
    let mut reported_missing = HashMap::<String, (u64, B256)>::new();
    let mut last_liveness = HashMap::<String, Instant>::new();
    let mut recovery_tried = HashMap::<String, Instant>::new();
    // When a round was first seen with its computation submitted and no output yet.
    let mut submitted_since = HashMap::<String, Instant>::new();
    let mut release_clock = ReleaseClock::default();
    let interfold =
        InterfoldContractFactory::create_read(&CONFIG.http_rpc_url, &CONFIG.interfold_address)
            .await?;

    loop {
        for e3_id in CurrentRoundRepository::new(store.clone())
            .get_round_ids()
            .await?
        {
            if done.contains(&e3_id) {
                continue;
            }
            let status = match CrispE3Repository::new(store.clone(), &e3_id)
                .get_status()
                .await
            {
                Ok(status) => status,
                Err(error) => {
                    warn!("[e3_id={e3_id}] Could not read the round: {error:#}");
                    continue;
                }
            };
            if matches!(status.as_str(), CIPHERTEXT_PUBLISHED | FINISHED) {
                release_staged(&e3_id, &availability);
                done.insert(e3_id);
                continue;
            }
            // A failed E3 never reaches a final local status, so the chain decides when its inputs
            // are no longer needed. Read at a slower pace than the remote chain.
            if last_liveness
                .get(&e3_id)
                .is_none_or(|at| at.elapsed() >= LIVENESS_INTERVAL)
            {
                last_liveness.insert(e3_id.clone(), Instant::now());
                match round_is_over(&interfold, &e3_id).await {
                    Ok(true) => {
                        info!(
                            "[e3_id={e3_id}] The round failed or can no longer produce an output"
                        );
                        release_staged(&e3_id, &availability);
                        done.insert(e3_id);
                        continue;
                    }
                    Ok(false) => {
                        if let Err(error) =
                            watch_posting_gate(&interfold, &store, &availability, &e3_id).await
                        {
                            warn!("[e3_id={e3_id}] Could not judge the posting gate: {error:#}");
                        }
                    }
                    Err(error) => {
                        warn!("[e3_id={e3_id}] Could not read the round stage: {error:#}")
                    }
                }
            }
            if matches!(status.as_str(), COMPUTING | PUBLISHING_CIPHERTEXT) {
                // The program server has the request. If it failed, or its callback was lost, nothing
                // else asks again until a restart: after `COMPUTE_RETRY_SECONDS` without an output,
                // the round is submitted again (a repeat can redo proof work, never publish twice).
                // A resubmission that met a busy program server asks again soon, not after the
                // whole retry interval.
                if busy_rounds().remove(&e3_id) {
                    submitted_since.insert(
                        e3_id.clone(),
                        since_after_busy(
                            Instant::now(),
                            Duration::from_secs(CONFIG.compute_retry_seconds),
                        ),
                    );
                }
                let since = *submitted_since
                    .entry(e3_id.clone())
                    .or_insert_with(Instant::now);
                let held = e3_id_to_u256(&e3_id)
                    .map(|round| availability.compute_output_received(round))
                    .unwrap_or(true);
                if CONFIG.compute_retry_seconds > 0
                    && !held
                    && since.elapsed() >= Duration::from_secs(CONFIG.compute_retry_seconds)
                {
                    let message = format!(
                        "the computation was submitted more than {} s ago and no output arrived; submitting it again",
                        CONFIG.compute_retry_seconds
                    );
                    error!("[e3_id={e3_id}] ALERT: {message}");
                    crate::server::alerts::raise(
                        crate::server::alerts::Severity::Critical,
                        "compute_retried",
                        Some(&e3_id),
                        &message,
                    );
                    submitted_since.remove(&e3_id);
                    // Only a round still waiting for its output moves: one that a callback or an
                    // output event advanced meanwhile is left alone.
                    match CrispE3Repository::new(store.clone(), &e3_id)
                        .try_reset_stalled_computation()
                        .await
                    {
                        Ok(true) => {
                            lock_resubmitting().insert(e3_id.clone());
                        }
                        Ok(false) => {}
                        Err(error) => warn!(
                            "[e3_id={e3_id}] Could not reset the round for another computation: {error:#}"
                        ),
                    }
                }
                continue;
            }
            submitted_since.remove(&e3_id);
            if !matches!(status.as_str(), ACTIVE | EXPIRED) {
                continue;
            }

            let Ok(e3_value) = e3_id_to_u256(&e3_id) else {
                continue;
            };
            if !availability.is_remote_round_tracked(e3_value) {
                // Rounds are posted for in order of their input deadline.
                let deadline = match CrispE3Repository::new(store.clone(), &e3_id).get_e3().await {
                    Ok(e3) => e3.input_window[1],
                    Err(_) => u64::MAX,
                };
                availability.track_remote_round(e3_value, deadline);
            }
            match ingest_round(&e3_id, store.clone(), &availability, source.as_ref()).await {
                Ok(Ingested {
                    stored,
                    missing,
                    read_through,
                }) => {
                    if stored > 0 {
                        info!("[e3_id={e3_id}] Ingested {stored} remote input(s)");
                    }
                    // The inputs are stored up to the block the ingest read through, so bytes whose
                    // attestation expired (and the release margin) before it can never be needed.
                    // A read that is behind one already seen came from a lagging backend: skip it.
                    let clock = read_through
                        .filter(|_| availability.releases_expired())
                        .and_then(|read| release_clock.observe(read));
                    if read_through.is_some() && availability.releases_expired() && clock.is_none()
                    {
                        warn!(
                            "[e3_id={e3_id}] The proven Aztec clock went backward; not releasing staged inputs on this pass"
                        );
                    }
                    if let (None, Some(clock)) = (&missing, clock) {
                        release_expired(&e3_id, clock, &availability);
                    }
                    match missing {
                        Some(missing) => {
                            // A post this server paid for can bring the bytes back from Avail. The
                            // read is bounded and tried every few minutes, not on every poll.
                            let mut recovered = false;
                            if recovery_tried
                                .get(&e3_id)
                                .is_none_or(|at| at.elapsed() >= RECOVERY_RETRY_INTERVAL)
                            {
                                recovery_tried.insert(e3_id.clone(), Instant::now());
                                match availability.recover_staged_input(e3_value, missing.1).await {
                                    Ok(true) => {
                                        recovered = true;
                                        info!(
                                            "[e3_id={e3_id}] Recovered input {} (ciphertext {}) from Avail",
                                            missing.0, missing.1
                                        );
                                    }
                                    Ok(false) => {}
                                    Err(error) => warn!(
                                        "[e3_id={e3_id}] Could not recover input {} (ciphertext {}) from Avail: {error:#}",
                                        missing.0, missing.1
                                    ),
                                }
                            }
                            if !recovered && reported_missing.get(&e3_id) != Some(&missing) {
                                warn!(
                                    "[e3_id={e3_id}] Remote input {} (ciphertext {}) was accepted \
                                     without bytes staged on this server; the round cannot be \
                                     computed until they are staged",
                                    missing.0, missing.1
                                );
                                crate::server::alerts::raise(
                                    crate::server::alerts::Severity::Critical,
                                    "input_accepted_without_bytes",
                                    Some(&e3_id),
                                    &format!(
                                        "remote input {} (ciphertext {}) was accepted without bytes staged on this server; the round cannot be computed until they are staged",
                                        missing.0, missing.1
                                    ),
                                );
                                reported_missing.insert(e3_id.clone(), missing);
                            }
                        }
                        None => {
                            reported_missing.remove(&e3_id);
                        }
                    }
                }
                Err(error) => {
                    warn!("[e3_id={e3_id}] Could not ingest remote inputs: {error:#}");
                    continue;
                }
            }

            if last_compute
                .get(&e3_id)
                .is_some_and(|at| at.elapsed() < COMPUTE_RETRY_INTERVAL)
            {
                continue;
            }
            if let Err(error) = compute_if_ready(&e3_id, store.clone(), &availability).await {
                error!("[e3_id={e3_id}] Could not compute the round: {error:#}");
                last_compute.insert(e3_id, Instant::now());
            }
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Raise the alert of a round that the posting gate holds too long: read how much time is left to
/// its compute deadline and let the gate judge it (`assess_gate`).
async fn watch_posting_gate<S: DataStore>(
    interfold: &InterfoldContract<ReadOnly>,
    store: &SharedStore<S>,
    availability: &AvailabilityService,
    e3_id: &str,
) -> eyre::Result<()> {
    let Some(root) = submitted_root(store, e3_id).await? else {
        return Ok(());
    };
    let e3_value = e3_id_to_u256(e3_id).map_err(report)?;
    let unposted = availability
        .unposted_inputs(e3_value, root.num_inputs)
        .map_err(report)?;
    // An output that is not staged yet is as late as a missing post: both need time before the
    // compute deadline.
    let output_owed = availability.cover_outstanding(e3_value);
    if unposted == 0 && !output_owed {
        return Ok(());
    }
    let deadlines = within(READ_TIMEOUT, interfold.get_deadlines(e3_value)).await?;
    let compute_deadline = deadlines.computeDeadline.saturating_to::<u64>();
    if compute_deadline == 0 {
        return Ok(());
    }
    let now = rpc::latest_timestamp(rpc::provider().await?).await?;
    let seconds_left = compute_deadline.saturating_sub(now);
    if unposted > 0 {
        availability.assess_gate(e3_value, unposted, seconds_left);
    }
    if output_owed {
        availability.assess_cover_timing(e3_value, seconds_left);
    }
    Ok(())
}

/// The staged bytes of a finished round are no longer needed.
fn release_staged(e3_id: &str, availability: &AvailabilityService) {
    let Ok(e3_value) = e3_id_to_u256(e3_id) else {
        return;
    };
    // The round has its output or can no longer get one, so nothing is left to post.
    availability.untrack_remote_round(e3_value);
    availability.finish_cover_round(e3_value);
    match availability.release_remote_objects(e3_value) {
        Ok(0) => {}
        Ok(released) => info!("[e3_id={e3_id}] Released {released} staged input(s)"),
        Err(error) => warn!("[e3_id={e3_id}] Could not release staged inputs: {error:#}"),
    }
}

/// The newest proven-block clock the ingest has read through, so that the release of staged bytes
/// never runs on a clock older than one already seen.
///
/// The proven tip and the logs come from separate calls, and a load-balanced node can answer them
/// from backends at different heights. A page whose clock is below the highest seen shows such a
/// lagging backend: its logs may be missing inputs the earlier read had, so the sweep skips that pass.
#[derive(Default)]
struct ReleaseClock {
    highest: u64,
}

impl ReleaseClock {
    /// Record a clock the ingest read through, and give it back only when it is not behind the
    /// highest seen: the clock to release against.
    fn observe(&mut self, clock: u64) -> Option<u64> {
        if clock < self.highest {
            return None;
        }
        self.highest = clock;
        Some(clock)
    }
}

/// Staged bytes whose attestation expired before the proven tip and that no accepted input uses
/// can never be cast, and would otherwise take storage until the round ends.
fn release_expired(e3_id: &str, proven_clock: u64, availability: &AvailabilityService) {
    let Ok(e3_value) = e3_id_to_u256(e3_id) else {
        return;
    };
    match availability.release_expired_remote_objects(e3_value, proven_clock) {
        Ok(0) => {}
        Ok(released) => {
            info!("[e3_id={e3_id}] Released {released} staged input(s) that were never cast")
        }
        Err(error) => warn!("[e3_id={e3_id}] Could not release expired staged inputs: {error:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::models::test_custom_params;
    use alloy::primitives::keccak256;
    use alloy::sol_types::SolValue;
    use async_trait::async_trait;
    use crisp_remote_input::{CensusRootPage, InputPage};
    use e3_fhe_params::{build_bfv_params_from_set_arc, BfvParamSet, BfvPreset};
    use e3_sdk::indexer::InMemoryStore;
    use std::sync::Mutex;
    use tokio::sync::RwLock;

    fn bfv() -> Arc<BfvParameters> {
        build_bfv_params_from_set_arc(BfvParamSet::from(BfvPreset::InsecureThreshold64))
    }

    fn store() -> SharedStore<InMemoryStore> {
        SharedStore::new(Arc::new(RwLock::new(InMemoryStore::new())))
    }

    fn root(num_inputs: u64) -> SubmittedRoot {
        SubmittedRoot {
            input_root: "7".to_string(),
            num_inputs,
        }
    }

    #[test]
    fn custom_params_of_a_remote_round_come_from_its_seven_words() {
        let encoded = <RemoteCustomParams as SolType>::abi_encode_params(&(
            U256::from(4),
            U256::from(10),
            U256::from(18),
            true,
            1u8,
            vec!["DEU".to_string(), "FRA".to_string()],
            U256::ZERO,
        ));

        let params = round_params(&encoded).unwrap();

        assert_eq!(params.num_options, "4");
        assert_eq!(params.credits.as_deref(), Some("10"));
        assert_eq!(params.credit_mode, CreditMode::Constant);
        assert_eq!(params.census_mode, CensusMode::Onchain);
        assert_eq!(params.token_address, Address::ZERO.to_string());

        // Rules do not change what the server reads: a round with none decodes the same.
        let plain = <RemoteCustomParams as SolType>::abi_encode_params(&(
            U256::from(4),
            U256::from(10),
            U256::from(18),
            true,
            0u8,
            Vec::<String>::new(),
            U256::ZERO,
        ));
        assert_eq!(round_params(&plain).unwrap().num_options, "4");

        // The earlier four-word layout is not this layout.
        let old = (U256::from(4), U256::from(10), U256::from(18), true).abi_encode_params();
        assert!(round_params(&old).is_err());
        assert!(round_params(&[0u8; 31]).is_err());
    }

    #[test]
    fn the_mock_document_flag_is_the_fourth_word_of_a_remote_round() {
        let with = |allow: bool| {
            <RemoteCustomParams as SolType>::abi_encode_params(&(
                U256::from(4),
                U256::from(10),
                U256::from(18),
                allow,
                0u8,
                Vec::<String>::new(),
                U256::ZERO,
            ))
        };

        assert!(allows_mock_documents(&with(true)).unwrap());
        assert!(!allows_mock_documents(&with(false)).unwrap());
        assert!(allows_mock_documents(&[0u8; 31]).is_err());
    }

    #[test]
    fn custom_params_of_a_list_round_are_its_options_and_root() {
        let encoded = (U256::from(3), U256::from(0x91)).abi_encode_params();

        let params = list_round_params(&encoded).unwrap();

        assert_eq!(params.num_options, "3");
        assert_eq!(params.credits.as_deref(), Some("1"));
        assert_eq!(params.credit_mode, CreditMode::Constant);
        assert_eq!(params.census_mode, CensusMode::Onchain);
        assert!(list_round_params(&encoded[..32]).is_err());
    }

    #[test]
    fn custom_params_of_a_gated_round_name_its_gates() {
        let (one, two) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let encoded = gated_params(&[one, two]);

        let params = gated_round_params(&encoded).unwrap();

        assert_eq!(params.num_options, "3");
        assert_eq!(params.credits.as_deref(), Some("1"));
        assert_eq!(params.census_mode, CensusMode::Onchain);
        assert_eq!(round_gates(&encoded).unwrap(), [one, two]);
        assert!(round_gates(&encoded[..96]).is_err());
    }

    #[test]
    fn custom_params_of_a_votes_round_are_the_seven_words_of_the_l1_program() {
        let token = Address::repeat_byte(0x77);
        let encoded = <VotesCustomParams as SolType>::abi_encode_params(&(
            token,
            U256::from(1_000),
            U256::from(3),
            U256::from(1),
            U256::ZERO,
            U256::from(2),
            U256::from(7),
        ));

        let params = votes_round_params(&encoded).unwrap();

        assert_eq!(params.token_address, token.to_string());
        assert_eq!(params.balance_threshold, "1000");
        assert_eq!(params.num_options, "3");
        assert_eq!(params.credit_mode, CreditMode::Custom);
        assert_eq!(params.credits, None);
        assert_eq!(params.census_mode, CensusMode::Onchain);
        assert_eq!(params.voting_power_divisor, "7");
        // The ZKPassport decoder, which a votes server ran by mistake, refuses this layout.
        assert!(round_params(&encoded).is_err());
        assert!(votes_round_params(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn compute_waits_for_the_root_a_live_round_and_every_input() {
        assert_eq!(compute_gate(None, ACTIVE, 3).unwrap(), ComputeGate::NotYet);
        assert_eq!(
            compute_gate(Some(&root(3)), ACTIVE, 2).unwrap(),
            ComputeGate::NotYet
        );
        assert_eq!(
            compute_gate(Some(&root(3)), ACTIVE, 3).unwrap(),
            ComputeGate::Go
        );
        assert_eq!(
            compute_gate(Some(&root(3)), EXPIRED, 3).unwrap(),
            ComputeGate::Go
        );
        // A round that is computing, or done, is not computed again.
        for status in [
            REQUESTED,
            COMPUTING,
            PUBLISHING_CIPHERTEXT,
            CIPHERTEXT_PUBLISHED,
            FINISHED,
        ] {
            assert_eq!(
                compute_gate(Some(&root(3)), status, 3).unwrap(),
                ComputeGate::NotYet,
                "{status}"
            );
        }
    }

    #[test]
    fn an_index_with_more_inputs_than_the_root_is_an_error() {
        assert!(compute_gate(Some(&root(2)), ACTIVE, 3).is_err());
    }

    #[tokio::test]
    async fn the_input_root_is_stored_per_round() {
        let store = store();

        record_input_root(store.clone(), "1", &root(2))
            .await
            .unwrap();

        assert_eq!(submitted_root(&store, "1").await.unwrap(), Some(root(2)));
        assert_eq!(submitted_root(&store, "2").await.unwrap(), None);
    }

    /// Serves `inputs` in pages of `page_size`, resuming after a cursor like the Aztec source: the
    /// cursor of an input is its index, and a page reports the position it scanned to.
    struct Pages {
        inputs: Vec<RemoteInput>,
        page_size: usize,
        requested_after: Mutex<Vec<Option<String>>>,
        /// The clock each page reports, by the order the pages are served; the last one repeats.
        clocks: Vec<Option<u64>>,
    }

    impl Pages {
        fn new(count: u64, page_size: usize) -> Self {
            let inputs = (0..count)
                .map(|index| RemoteInput {
                    e3_id: U256::from(1),
                    index,
                    slot: Address::repeat_byte(index as u8 + 1),
                    commitment: B256::repeat_byte(index as u8 + 1),
                    ciphertext_hash: keccak256(bytes_of(index)),
                    parent_index_plus_one: 0,
                    cursor: index.to_string(),
                })
                .collect();
            Self {
                inputs,
                page_size,
                requested_after: Mutex::new(Vec::new()),
                clocks: Vec::new(),
            }
        }
    }

    fn bytes_of(index: u64) -> Vec<u8> {
        vec![index as u8 + 1; 3]
    }

    #[async_trait]
    impl RemoteInputSource for Pages {
        async fn fetch_inputs(&self, _e3_id: U256, after: Option<&str>) -> eyre::Result<InputPage> {
            self.requested_after
                .lock()
                .unwrap()
                .push(after.map(str::to_owned));
            let start = after.map_or(0, |after| after.parse::<usize>().unwrap() + 1);
            let page: Vec<_> = self
                .inputs
                .iter()
                .skip(start)
                .take(self.page_size)
                .cloned()
                .collect();
            let served = self.requested_after.lock().unwrap().len() as u64;
            Ok(InputPage {
                scanned_to: page.last().map(|input| input.cursor.clone()),
                more: page.len() == self.page_size,
                inputs: page,
                proven_timestamp: self
                    .clocks
                    .get(served as usize - 1)
                    .or(self.clocks.last())
                    .copied()
                    .flatten(),
            })
        }

        async fn census_roots(
            &self,
            _e3_id: U256,
            _after: Option<&str>,
            _proven_only: bool,
        ) -> eyre::Result<CensusRootPage> {
            Ok(CensusRootPage::default())
        }

        async fn latest_timestamp(&self) -> eyre::Result<u64> {
            Ok(0)
        }
    }

    async fn round(store: &SharedStore<InMemoryStore>) -> CrispE3Repository<InMemoryStore> {
        let mut repo = CrispE3Repository::new(store.clone(), "1");
        repo.initialize_round(
            test_custom_params(),
            Address::repeat_byte(0x11),
            "requester".to_string(),
            100,
            100,
            1,
        )
        .await
        .unwrap();
        repo
    }

    fn staged_all(input: &RemoteInput) -> eyre::Result<Option<Vec<u8>>> {
        Ok(Some(bytes_of(input.index)))
    }

    #[tokio::test]
    async fn every_page_of_inputs_is_stored_with_its_staged_bytes() {
        let store = store();
        let repo = round(&store).await;
        let source = Pages::new(5, 2);

        let outcome = ingest_inputs(store.clone(), "1", &bfv(), &source, staged_all)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            Ingested {
                stored: 5,
                missing: None,
                read_through: None
            }
        );
        let snapshot = repo.get_input_snapshot().await.unwrap();
        assert_eq!(
            snapshot.ciphertexts,
            (0..5)
                .map(|index| (bytes_of(index), index))
                .collect::<Vec<_>>()
        );
        assert_eq!(snapshot.commitments[3], [4u8; 32]);
        assert_eq!(snapshot.slots[3], [4u8; 20]);
        // 5 inputs in pages of 2: a third page, short, ends the pass.
        assert_eq!(source.requested_after.lock().unwrap().len(), 3);
    }

    /// The pass has read the chain through the oldest block any page read: a page from a backend
    /// that lags can end the pass before logs that a later page would have shown.
    #[tokio::test]
    async fn the_pass_reports_the_oldest_clock_of_the_pages_it_read() {
        let pass = |clocks: Vec<Option<u64>>| async {
            let store = store();
            round(&store).await;
            let mut source = Pages::new(5, 2);
            source.clocks = clocks;
            ingest_inputs(store.clone(), "1", &bfv(), &source, staged_all)
                .await
                .unwrap()
                .read_through
        };

        // Three pages, each at a newer block.
        assert_eq!(
            pass(vec![Some(1_000), Some(1_010), Some(1_020)]).await,
            Some(1_000)
        );
        // The middle page came from a backend that lagged: the pass is only as new as it.
        assert_eq!(
            pass(vec![Some(1_000), Some(900), Some(1_020)]).await,
            Some(900)
        );
        // A page that cannot say how far it read leaves the pass without a clock.
        assert_eq!(pass(vec![Some(1_000), None, Some(1_020)]).await, None);
        assert_eq!(pass(vec![]).await, None);
    }

    /// The release never runs on a clock older than one already seen.
    #[test]
    fn the_release_clock_never_goes_backward() {
        let mut clock = ReleaseClock::default();

        assert_eq!(clock.observe(1_000), Some(1_000));
        assert_eq!(clock.observe(1_000), Some(1_000));
        assert_eq!(clock.observe(1_500), Some(1_500));
        // A read behind the highest seen is a lagging backend: no release on it, and it does not
        // lower what later reads are held to.
        assert_eq!(clock.observe(1_200), None);
        assert_eq!(clock.observe(1_499), None);
        assert_eq!(clock.observe(1_500), Some(1_500));
        assert_eq!(clock.observe(2_000), Some(2_000));
    }

    #[tokio::test]
    async fn a_later_pass_resumes_after_what_it_stored() {
        let store = store();
        round(&store).await;
        let source = Pages::new(3, 20);
        ingest_inputs(store.clone(), "1", &bfv(), &source, staged_all)
            .await
            .unwrap();
        source.requested_after.lock().unwrap().clear();

        let outcome = ingest_inputs(store.clone(), "1", &bfv(), &source, staged_all)
            .await
            .unwrap();

        assert_eq!(outcome.stored, 0);
        assert_eq!(
            *source.requested_after.lock().unwrap(),
            vec![Some("2".to_string())]
        );
    }

    #[tokio::test]
    async fn an_input_without_staged_bytes_stops_the_pass_and_is_retried() {
        let store = store();
        let repo = round(&store).await;
        let source = Pages::new(4, 20);
        let hole = source.inputs[2].ciphertext_hash;
        let without_third = move |input: &RemoteInput| {
            Ok((input.ciphertext_hash != hole).then(|| bytes_of(input.index)))
        };

        let outcome = ingest_inputs(store.clone(), "1", &bfv(), &source, without_third)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            Ingested {
                stored: 2,
                missing: Some((2, hole)),
                read_through: None
            }
        );
        assert_eq!(
            repo.get_input_snapshot().await.unwrap().ciphertexts.len(),
            2
        );

        // Once the bytes are staged the next pass stores the rest, from the cursor.
        source.requested_after.lock().unwrap().clear();
        let outcome = ingest_inputs(store.clone(), "1", &bfv(), &source, staged_all)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            Ingested {
                stored: 2,
                missing: None,
                read_through: None
            }
        );
        assert_eq!(
            *source.requested_after.lock().unwrap(),
            vec![Some("1".to_string())]
        );
        assert_eq!(
            repo.get_input_snapshot().await.unwrap().ciphertexts.len(),
            4
        );
    }

    /// The count the gate reads from the round record is the count of the snapshot it computes.
    #[tokio::test]
    async fn the_record_count_matches_the_snapshot() {
        let store = store();
        let repo = round(&store).await;
        ingest_inputs(store.clone(), "1", &bfv(), &Pages::new(3, 20), staged_all)
            .await
            .unwrap();

        let record = repo.get_crisp().await.unwrap();
        let snapshot = repo.get_input_snapshot().await.unwrap();

        assert_eq!(record.input_commitments.len(), snapshot.ciphertexts.len());
        assert_eq!(
            compute_gate(
                Some(&root(3)),
                &record.status,
                record.input_commitments.len()
            )
            .unwrap(),
            ComputeGate::NotYet,
            "a round that is not started is not computed"
        );
    }

    const SINGLE_INPUT_TREE: &str =
        include_str!("../../../../packages/crisp-contracts/tests/fixtures/input-tree.json");
    const THREE_INPUT_TREE: &str =
        include_str!("../../../../packages/crisp-contracts/tests/fixtures/input-tree-append.json");

    fn unhex(value: &serde_json::Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }

    /// The inputs of a tree that a real `CRISPProgram` built, as a snapshot, with the root it
    /// produced.
    fn contract_tree(fixture: &str) -> (Vec<u8>, InputSnapshot, SubmittedRoot) {
        let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let mut snapshot = InputSnapshot {
            ciphertexts: vec![],
            commitments: vec![],
            slots: vec![],
            parents: vec![],
            usable: vec![],
        };
        for (index, entry) in fixture["inputs"].as_array().unwrap().iter().enumerate() {
            snapshot
                .ciphertexts
                .push((unhex(&entry["encryptedVote"]), index as u64));
            snapshot
                .commitments
                .push(unhex(&entry["commitment"]).try_into().unwrap());
            snapshot
                .slots
                .push(unhex(&entry["slot"]).try_into().unwrap());
            let parent = &entry["parentIndexPlusOne"];
            snapshot.parents.push(
                parent
                    .as_u64()
                    .or_else(|| parent.as_str().and_then(|text| text.parse().ok()))
                    .unwrap(),
            );
            snapshot.usable.push(true);
        }
        let (params, _) =
            e3_fhe_params::build_pair_for_preset(BfvPreset::InsecureThreshold64).unwrap();
        let root = U256::from_be_slice(&unhex(&fixture["inputRoot"]));
        (
            e3_fhe_params::encode_bfv_params(&params),
            snapshot,
            SubmittedRoot {
                input_root: root.to_string(),
                num_inputs: fixture["inputs"].as_array().unwrap().len() as u64,
            },
        )
    }

    /// The rebuilt root is the one the contract produced, for one leaf and for several.
    #[tokio::test]
    async fn the_rebuilt_root_is_the_one_a_contract_produced() {
        for fixture in [SINGLE_INPUT_TREE, THREE_INPUT_TREE] {
            let (params, snapshot, root) = contract_tree(fixture);
            let count = snapshot.ciphertexts.len();

            let snapshot = verify_input_root(params, snapshot, &root).await.unwrap();

            assert_eq!(snapshot.ciphertexts.len(), count);
        }
    }

    /// An input set that is not the one the root commits to is refused, though its size matches.
    #[tokio::test]
    async fn a_root_over_other_inputs_is_refused() {
        let (params, mut snapshot, root) = contract_tree(THREE_INPUT_TREE);
        // Entry 1 is not selected, so the output stands and only its leaf, and so the root, moves.
        snapshot.commitments[1][0] ^= 1;
        let error = verify_input_root(params.clone(), snapshot, &root)
            .await
            .err()
            .expect("another commitment builds another tree");
        assert!(error.to_string().contains("refusing to compute"), "{error}");

        let (_, snapshot, mut root) = contract_tree(THREE_INPUT_TREE);
        root.input_root = "1".to_string();
        assert!(verify_input_root(params, snapshot, &root).await.is_err());
    }

    #[test]
    fn a_round_is_over_when_it_failed_or_its_compute_window_passed_without_an_output() {
        // The stage alone ends it when it failed or already holds an output.
        for stage in [E3Stage::Failed, E3Stage::CiphertextReady, E3Stage::Complete] {
            assert!(is_over(&stage, u64::MAX, 0), "{stage:?}");
        }
        // Still waiting for the compute: over once the deadline has passed.
        assert!(!is_over(&E3Stage::KeyPublished, 100, 99));
        assert!(is_over(&E3Stage::KeyPublished, 100, 100));
        // Interfold sets the deadline at key publication: zero means not set yet, not passed.
        assert!(!is_over(&E3Stage::Requested, 0, 1_794_000_000));
        assert!(!is_over(&E3Stage::CommitteeFinalized, 0, 1_794_000_000));
    }

    /// After a 429 on a resubmission the round is asked about again in half an hour, not after the
    /// whole retry interval; a short interval is not stretched.
    #[test]
    fn a_busy_resubmission_is_due_again_in_half_an_hour() {
        let now = Instant::now();
        let day = Duration::from_secs(30 * 3_600);
        let since = since_after_busy(now, day);
        let due_in = day.saturating_sub(since.elapsed());
        assert!(due_in <= BUSY_BACKOFF && due_in + Duration::from_secs(5) >= BUSY_BACKOFF);
        // A retry interval already shorter than the backoff is left as it is.
        let short = Duration::from_secs(60);
        assert!(since_after_busy(now, short).elapsed() < Duration::from_secs(5));
    }
}
