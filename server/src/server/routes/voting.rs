// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::{
    chain::{admit, charge, identify},
    state::job_response,
};
use crate::config::ProgramKind;
use crate::server::{
    app_data::AppData,
    data_availability::{
        input_rejection_message, throttled_message, AvailabilityService, CoverAccessError,
        ExternalOutputError, RemoteInputRequest, MAX_SEAL_BYTES,
    },
    models::{
        canonical_e3_id, e3_id_to_u256, InputSelectionRequest, RemoteInputAttestation,
        RemoteInputConfig, RemoteInputSubmission, VoteRequest, VoteResponse, VoteResponseStatus,
        VoteStatusRequest, VoteStatusResponse,
    },
    rate_limit::{ChainRateLimiter, RateLimiter},
    repo::parse_slot_address,
    CONFIG,
};
use actix_web::{
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    http::StatusCode,
    middleware::{from_fn, Next},
    web, HttpRequest, HttpResponse, Responder,
};
use alloy::hex::encode_prefixed;
use alloy::primitives::{keccak256, B256, U256};
use log::{error, info, warn};
use serde::Deserialize;
use std::str::FromStr;

/// Cost of one selection read in the caller's read window. The server answers from its own index
/// and makes no upstream call.
const SELECTION_READ_COST: usize = 1;
/// Upstream reads before an external output is stored: the E3 stage, the E3, its deadlines, and
/// the chain time.
const EXTERNAL_OUTPUT_READ_COST: usize = 4;
/// A read of one stored object (up to a megabyte), of a slot's activity, and of the page of
/// coordinates that costs one unit per this many records.
const OBJECT_READ_COST: usize = 2;
const STATUS_READ_COST: usize = 1;
const COORDINATES_RECORDS_PER_UNIT: usize = 10;

/// The caller's voting window, charged before the body of the request is read: the extractors run
/// before a handler does, so a window checked in the handler is checked after the megabytes were
/// buffered and parsed.
async fn voting_window<B: MessageBody + 'static>(
    request: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    if let Some(limiter) = request.app_data::<web::Data<RateLimiter>>() {
        let trust = request
            .app_data::<web::Data<ChainRateLimiter>>()
            .is_some_and(|chain| chain.trusts_proxy_headers());
        let caller = identify(request.request(), trust);
        if limiter.check_caller(&caller).is_err() {
            warn!(
                "Rate limit (caller) refused {} from {caller}",
                request.path()
            );
            let response = HttpResponse::TooManyRequests()
                .json(failed("Too many votes from this address, slow down"));
            return Ok(request.into_response(response).map_into_right_body());
        }
    }
    next.call(request)
        .await
        .map(ServiceResponse::map_into_left_body)
}

/// `/voting/broadcast`: a program whose inputs live on Aztec has none, and says so before it reads
/// a body.
async fn broadcast_guard<B: MessageBody + 'static>(
    request: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    // Without the voting window nothing here has a say: the handler answers (or cannot be built).
    if request.app_data::<web::Data<RateLimiter>>().is_none() {
        return next
            .call(request)
            .await
            .map(ServiceResponse::map_into_left_body);
    }
    if CONFIG.is_aztec() {
        let response = HttpResponse::BadRequest().json(failed(
            "Inputs of this program are accepted on Aztec; stage them at /voting/remote-input",
        ));
        return Ok(request.into_response(response).map_into_right_body());
    }
    voting_window(request, next).await
}

/// `/voting/remote-input`: only a program with inputs on Aztec serves it.
async fn remote_input_guard<B: MessageBody + 'static>(
    request: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    if request.app_data::<web::Data<RateLimiter>>().is_none() {
        return next
            .call(request)
            .await
            .map(ServiceResponse::map_into_left_body);
    }
    if !CONFIG.is_aztec() {
        return Ok(request
            .into_response(HttpResponse::NotFound().finish())
            .map_into_right_body());
    }
    voting_window(request, next).await
}

pub fn setup_routes(config: &mut web::ServiceConfig) {
    config.service(
        web::resource("/availability/objects/{content_hash}")
            .app_data(web::PayloadConfig::new(
                e3_data_availability::MAX_OBJECT_BYTES,
            ))
            .route(web::get().to(get_available_object))
            .route(web::put().to(put_external_output)),
    );
    config.route("/availability/cover/{e3_id}", web::get().to(get_cover));
    config.route(
        "/availability/cover-input/{e3_id}",
        web::get().to(get_cover_input),
    );
    config.route(
        "/availability/cover-input/{e3_id}/input",
        web::get().to(get_cover_input_bytes),
    );
    config.service(
        web::resource("/availability/cover-seal/{e3_id}")
            .app_data(web::PayloadConfig::new(MAX_SEAL_BYTES))
            .route(web::post().to(post_cover_seal)),
    );
    config.route(
        "/availability/coordinates/{e3_id}",
        web::get().to(get_coordinates),
    );
    config.service(
        web::scope("/voting")
            .service(
                web::resource("/broadcast")
                    .app_data(crate::server::payloads::staging_json())
                    .wrap(from_fn(broadcast_guard))
                    .route(web::post().to(broadcast_encrypted_vote)),
            )
            .route(
                "/availability/{job_id}",
                web::get().to(get_availability_status),
            )
            .service(
                web::resource("/status")
                    .app_data(crate::server::payloads::read_json())
                    .route(web::post().to(get_vote_status)),
            )
            .service(
                web::resource("/selection")
                    .app_data(crate::server::payloads::read_json())
                    .route(web::post().to(get_input_selection)),
            )
            .service(
                web::resource("/remote-input")
                    .app_data(crate::server::payloads::staging_json())
                    .wrap(from_fn(remote_input_guard))
                    .route(web::post().to(stage_remote_input)),
            )
            .route("/remote-input/config", web::get().to(remote_input_config))
            .service(
                web::resource("/remote-input/fee-ticket")
                    .app_data(super::fee_ticket::json_config())
                    .route(web::post().to(super::fee_ticket::issue_fee_ticket)),
            )
            .route(
                "/remote-input/fee-ticket/config",
                web::get().to(super::fee_ticket::fee_ticket_config),
            )
            .route(
                "/remote-input/enroll",
                web::post().to(super::enroll::enroll),
            ),
    );
}

/// A `FailedBroadcast` body that carries only `message`.
fn failed(message: impl Into<String>) -> VoteResponse {
    VoteResponse {
        status: VoteResponseStatus::FailedBroadcast,
        tx_hash: None,
        job_id: None,
        encoded_proof: None,
        message: Some(message.into()),
    }
}

/// The answer to an availability-service error: 400 when the service conclusively rejected the
/// ballot, 503 for any other failure.
fn availability_error(e3_key: &str, error: &anyhow::Error) -> HttpResponse {
    if let Some(message) = input_rejection_message(error) {
        warn!("[e3_id={e3_key}] Vote rejected: {error}");
        return HttpResponse::BadRequest().json(failed(message));
    }
    if let Some(message) = throttled_message(error) {
        warn!("[e3_id={e3_key}] Staging throttled: {error}");
        return HttpResponse::TooManyRequests().json(failed(message));
    }
    error!("[e3_id={e3_key}] Availability service failed: {error}");
    HttpResponse::ServiceUnavailable().json(failed(
        "The availability service is temporarily unavailable",
    ))
}

#[derive(Deserialize)]
struct ObjectQuery {
    /// A round: look in the bytes staged for it too (`GET /availability/objects/{hash}?e3_id=`).
    e3_id: Option<String>,
}

/// The bytes behind a content hash: an output this server holds, and with `?e3_id=` the ciphertext
/// staged for that round, which is served as soon as it is attested, not once the Aztec epoch that
/// holds its input is proven. A staged object is public in the end (it is posted to Avail), and
/// the caller checks the bytes against the hash, so a client can tell a slot's head from one it
/// merely cannot read yet.
async fn get_available_object(
    request: HttpRequest,
    content_hash: web::Path<String>,
    query: web::Query<ObjectQuery>,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    if let Err(refusal) = charge(
        &request,
        &limiter,
        OBJECT_READ_COST,
        "/availability/objects",
    ) {
        return refusal;
    }
    let normalized = content_hash.strip_prefix("0x").unwrap_or(&content_hash);
    if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return HttpResponse::BadRequest().body("Invalid content hash");
    }
    let found = availability
        .object(&content_hash)
        .and_then(|held| match (held, &query.e3_id) {
            (Some(bytes), _) => Ok(Some(bytes)),
            (None, Some(e3_id)) => {
                let Ok(e3_id) = e3_id_to_u256(e3_id) else {
                    return Ok(None);
                };
                availability.remote_object(e3_id, B256::from_str(&format!("0x{normalized}"))?)
            }
            (None, None) => Ok(None),
        });
    match found {
        Ok(Some(bytes)) => HttpResponse::Ok()
            .content_type("application/octet-stream")
            .body(bytes),
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error!("Failed to read an availability object: {error}");
            HttpResponse::InternalServerError().body("Availability storage is unavailable")
        }
    }
}

/// The state of a round's availability cover and, once the cover and the compute guest's output
/// exist, the complete proof for `publishCiphertextOutput`: anyone can publish the round with it.
/// 404 when this server proves no cover for the round.
async fn get_cover(
    request: HttpRequest,
    e3_id: web::Path<String>,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let Ok(e3_id) = canonical_e3_id(&e3_id).and_then(|id| e3_id_to_u256(&id)) else {
        return HttpResponse::BadRequest().body("Invalid round id");
    };
    if let Err(refusal) = charge(
        &request,
        &limiter,
        SELECTION_READ_COST,
        "/availability/cover",
    ) {
        return refusal;
    }
    match availability.cover_view(e3_id) {
        Ok(Some(view)) => HttpResponse::Ok().json(view),
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error!("[e3_id={e3_id}] Could not read the availability cover: {error:#}");
            HttpResponse::ServiceUnavailable().body("The availability cover is unavailable")
        }
    }
}

/// Cost in the caller's read window of a cover input (every leaf is hashed when it is not cached)
/// and of a seal (a rebuild at worst, and a call to the node).
const COVER_INPUT_COST: usize = 200;
const COVER_SEAL_COST: usize = 100;

/// The answer to a cover input or seal that cannot be served.
fn cover_access_error(e3_id: U256, error: CoverAccessError) -> HttpResponse {
    match error {
        CoverAccessError::Unavailable => HttpResponse::NotFound().finish(),
        CoverAccessError::NotReady { reason, missing } => HttpResponse::build(
            StatusCode::from_u16(425).expect("425 is a status"),
        )
        .json(serde_json::json!({ "status": "not_ready", "reason": reason, "missing": missing })),
        CoverAccessError::Blocked(reason) => HttpResponse::Conflict()
            .json(serde_json::json!({ "status": "blocked", "reason": reason })),
        CoverAccessError::BadSeal(reason) => HttpResponse::UnprocessableEntity()
            .json(serde_json::json!({ "status": "refused", "reason": reason })),
        CoverAccessError::Busy => HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", "30"))
            .body("other seals are being checked; try again shortly"),
        CoverAccessError::Failed(error) => {
            error!("[e3_id={e3_id}] The availability cover could not be served: {error:#}");
            HttpResponse::ServiceUnavailable().body("The availability cover is unavailable")
        }
    }
}

fn round_of(e3_id: &str) -> Result<U256, HttpResponse> {
    canonical_e3_id(e3_id)
        .and_then(|id| e3_id_to_u256(&id))
        .map_err(|_| HttpResponse::BadRequest().body("Invalid round id"))
}

/// What a party that proves the round's availability cover proves: the journal, the ranges and the
/// pinned guest, with the size and digest of the input. Public: it is all public data. 425 with what
/// is missing while the round is not ready.
async fn get_cover_input(
    request: HttpRequest,
    e3_id: web::Path<String>,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let e3_id = match round_of(&e3_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    if let Err(refusal) = charge(
        &request,
        &limiter,
        COVER_INPUT_COST,
        "/availability/cover-input",
    ) {
        return refusal;
    }
    match availability.cover_input(e3_id).await {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(error) => cover_access_error(e3_id, error),
    }
}

/// The input of guest B for the round as it stands, as the OpenVM worker reads it.
async fn get_cover_input_bytes(
    request: HttpRequest,
    e3_id: web::Path<String>,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let e3_id = match round_of(&e3_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    if let Err(refusal) = charge(
        &request,
        &limiter,
        COVER_INPUT_COST,
        "/availability/cover-input",
    ) {
        return refusal;
    }
    match availability.cover_input_bytes(e3_id).await {
        Ok(prepared) => HttpResponse::Ok()
            .content_type("application/octet-stream")
            .body(web::Bytes::copy_from_slice(prepared.input())),
        Err(error) => cover_access_error(e3_id, error),
    }
}

/// A seal for the round's availability cover, from anyone. It is kept only if the program's receipt
/// verifier accepts it for the round's current input.
async fn post_cover_seal(
    request: HttpRequest,
    e3_id: web::Path<String>,
    seal: web::Bytes,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let e3_id = match round_of(&e3_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    if let Err(refusal) = charge(
        &request,
        &limiter,
        COVER_SEAL_COST,
        "/availability/cover-seal",
    ) {
        return refusal;
    }
    match availability.submit_cover_seal(e3_id, &seal).await {
        Ok(accepted) => HttpResponse::Ok().json(accepted),
        Err(error) => cover_access_error(e3_id, error),
    }
}

/// Inputs per page of `GET /availability/coordinates/{e3_id}`.
const COORDINATES_DEFAULT_LIMIT: usize = 200;
const COORDINATES_MAX_LIMIT: usize = 500;

#[derive(Deserialize)]
struct CoordinatesQuery {
    #[serde(default)]
    from: u64,
    limit: Option<usize>,
}

/// Where each input of a round sits on Avail, with its bridge proof once proven, from input
/// `from`, a page at a time. Independent of the cover, so a voter or a replacement operator can post
/// a missing ciphertext, or rebuild the cover, without this server's database.
async fn get_coordinates(
    request: HttpRequest,
    e3_id: web::Path<String>,
    query: web::Query<CoordinatesQuery>,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let Ok(e3_id) = canonical_e3_id(&e3_id).and_then(|id| e3_id_to_u256(&id)) else {
        return HttpResponse::BadRequest().body("Invalid round id");
    };
    let limit = query
        .limit
        .unwrap_or(COORDINATES_DEFAULT_LIMIT)
        .clamp(1, COORDINATES_MAX_LIMIT);
    // Charged for the records it reads and renders, before it reads them.
    if let Err(refusal) = charge(
        &request,
        &limiter,
        SELECTION_READ_COST + limit.div_ceil(COORDINATES_RECORDS_PER_UNIT),
        "/availability/coordinates",
    ) {
        return refusal;
    }
    // A sled read and a JSON decode for each record: off the async workers.
    let from = query.from;
    let reader = availability.clone().into_inner();
    let page = web::block(move || reader.leaf_coordinates(e3_id, from, limit)).await;
    let page = match page {
        Ok(page) => page,
        Err(error) => {
            error!("[e3_id={e3_id}] The Avail coordinates read was cancelled: {error}");
            return HttpResponse::ServiceUnavailable()
                .body("The Avail coordinates are unavailable");
        }
    };
    match page {
        Ok(Some(page)) => HttpResponse::Ok().json(page),
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error!("[e3_id={e3_id}] Could not read the Avail coordinates: {error:#}");
            HttpResponse::ServiceUnavailable().body("The Avail coordinates are unavailable")
        }
    }
}

#[derive(Deserialize)]
struct ExternalOutputQuery {
    e3_id: String,
}

/// Store the aggregate ciphertext of another E3 program, so ciphernodes that read this server
/// can fetch it. See `AvailabilityService::store_external_output` for what is accepted.
async fn put_external_output(
    request: HttpRequest,
    content_hash: web::Path<String>,
    query: web::Query<ExternalOutputQuery>,
    body: web::Bytes,
    availability: web::Data<AvailabilityService>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    let Ok(content_hash) = B256::from_str(&content_hash) else {
        return HttpResponse::BadRequest().body("Invalid content hash");
    };
    if let Err(refusal) = charge(
        &request,
        &limiter,
        EXTERNAL_OUTPUT_READ_COST,
        "/availability/objects",
    ) {
        return refusal;
    }
    match availability
        .store_external_output(&query.e3_id, content_hash, &body)
        .await
    {
        Ok(()) => {
            info!(
                "[e3_id={}] Stored external output {content_hash}",
                query.e3_id
            );
            HttpResponse::Ok().finish()
        }
        Err(ExternalOutputError::Disabled) => HttpResponse::NotFound().finish(),
        Err(ExternalOutputError::Invalid(message)) => HttpResponse::BadRequest().body(message),
        Err(ExternalOutputError::NotReferenced(message)) => HttpResponse::Conflict().body(message),
        Err(ExternalOutputError::Full) => HttpResponse::InsufficientStorage()
            .body("External output storage is full; retry after a decryption deadline passes"),
        Err(ExternalOutputError::Unavailable(error)) => {
            error!(
                "[e3_id={}] Could not store an external output: {error}",
                query.e3_id
            );
            HttpResponse::ServiceUnavailable().body("Availability storage is unavailable")
        }
    }
}

/// The slot activity for an address in a round.
///
/// Reports whether the slot holds any published entry, not whether its owner voted: a mask is
/// indistinguishable from a vote by design, and the server does not track who submitted what.
/// A client that wants "did I vote" must remember its own submissions.
async fn get_vote_status(
    http_request: HttpRequest,
    data: web::Json<VoteStatusRequest>,
    store: web::Data<AppData>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    if let Err(refusal) = charge(&http_request, &limiter, STATUS_READ_COST, "/voting/status") {
        return refusal;
    }
    let request = data.into_inner();
    let e3_id = match canonical_e3_id(&request.round_id) {
        Ok(e3_id) => e3_id,
        Err(e) => return HttpResponse::BadRequest().json(e.to_string()),
    };
    info!("[e3_id={e3_id}] Checking slot activity");

    // Validated before any storage access: a malformed address is the client's error, not a
    // database failure.
    let slot = match parse_slot_address(&request.address) {
        Ok(slot) => slot,
        Err(e) => return HttpResponse::BadRequest().json(e.to_string()),
    };

    let round = store.e3(&e3_id);
    let slot_active = match round.slot_has_activity(slot).await {
        Ok(active) => active,
        Err(e) => {
            error!("[e3_id={e3_id}] Database error checking slot activity: {e:?}");
            return HttpResponse::InternalServerError().json("Internal server error");
        }
    };

    // A round without readable state still answers; `round_status` is null.
    let round_status = match round.get_e3_state_lite().await {
        Ok(state) => Some(state.status),
        Err(e) => {
            warn!("[e3_id={e3_id}] Could not read the round status: {e:?}");
            None
        }
    };

    HttpResponse::Ok().json(VoteStatusResponse {
        round_id: e3_id,
        address: request.address,
        slot_active,
        round_status,
    })
}

/// Report where one submitted input stands in the selection of its slot.
///
/// The body names the input by round, slot, commitment, content hash, and parent, so no
/// identifier travels in the URL. The answer is `not_indexed`, `selection_pending`, `selected`,
/// or `excluded` with a reason, and the tree index of the current slot head. 404 when this
/// server has no record of the round. Each call is charged to the caller's read window, and 429
/// answers a caller past it.
async fn get_input_selection(
    http_request: HttpRequest,
    data: web::Json<InputSelectionRequest>,
    store: web::Data<AppData>,
    limiter: web::Data<ChainRateLimiter>,
) -> impl Responder {
    if admit(&http_request, &limiter, SELECTION_READ_COST).is_err() {
        // The caller stays out of the log line: on a voting route it would tie a caller to the
        // inputs that it follows.
        warn!("Rate limit refused /voting/selection");
        return HttpResponse::TooManyRequests()
            .json("Too many requests from this address, slow down");
    }
    let request = data.into_inner();
    let e3_id = match canonical_e3_id(&request.round_id) {
        Ok(e3_id) => e3_id,
        Err(e) => return HttpResponse::BadRequest().json(e.to_string()),
    };
    let Ok(slot) = parse_slot_address(&request.slot_address) else {
        return HttpResponse::BadRequest().json("Invalid slot address");
    };
    let Ok(commitment) = B256::from_str(&request.encrypted_vote_commitment) else {
        return HttpResponse::BadRequest().json("Invalid encrypted vote commitment");
    };
    let Ok(content_hash) = B256::from_str(&request.encrypted_vote_hash) else {
        return HttpResponse::BadRequest().json("Invalid encrypted vote hash");
    };

    match store
        .e3(&e3_id)
        .get_input_selection(
            slot,
            commitment.0,
            request.parent_index_plus_one,
            content_hash.0,
        )
        .await
    {
        Ok(Some(selection)) => HttpResponse::Ok().json(selection),
        Ok(None) => HttpResponse::NotFound().json(format!("No record of round {e3_id}")),
        Err(e) => {
            error!("[e3_id={e3_id}] Could not resolve an input selection: {e}");
            HttpResponse::InternalServerError().json("Internal server error")
        }
    }
}

/// Broadcast an encrypted vote to the blockchain.
///
/// The relay signs and pays for the transaction, so the input is dry-run first — an invalid
/// proof, a stale parent, or a closed window is refused as a client error instead of costing a
/// reverted transaction — and traffic is rate limited per caller and globally.
async fn broadcast_encrypted_vote(
    request: HttpRequest,
    data: web::Json<VoteRequest>,
    limiter: web::Data<RateLimiter>,
    availability: web::Data<AvailabilityService>,
) -> impl Responder {
    if CONFIG.is_aztec() {
        return HttpResponse::BadRequest().json(failed(
            "Inputs of this program are accepted on Aztec; stage them at /voting/remote-input",
        ));
    }
    // The caller's window was charged before the body was read (`voting_window`): it is what stops
    // one caller spending the relay's gas, and it does not depend on a handler being reached. A
    // later global reservation is returned if validation or infrastructure fails before a durable
    // availability job is admitted.
    let caller = identify(&request, CONFIG.trust_proxy_headers);
    let vote = data.into_inner();
    let e3_id = match e3_id_to_u256(&vote.round_id) {
        Ok(e3_id) => e3_id,
        Err(e) => return HttpResponse::BadRequest().json(e.to_string()),
    };
    let e3_key = e3_id.to_string();

    info!("[e3_id={e3_key}] Broadcasting encrypted vote");

    // The client already encodes the proof; this only decodes the hex.
    let hex_str = vote
        .encoded_proof
        .strip_prefix("0x")
        .unwrap_or(&vote.encoded_proof);
    let encoded_proof = match hex::decode(hex_str) {
        Ok(decoded) => decoded,
        Err(e) => {
            error!("[e3_id={e3_key}] Failed to decode encoded_proof: {e:?}");
            return HttpResponse::BadRequest().json(failed("Invalid hex encoded proof"));
        }
    };

    // A repeat of a statement that already has durable work creates nothing and spends nothing.
    // Answer it before the funding window is touched: charging a replay would let one caller
    // consume the allowance that new votes need, and near the commitment cutoff that stops
    // honest voters. The caller traffic window above still bounds a replay loop.
    match availability
        .existing_input_job(&e3_key, &encoded_proof)
        .await
    {
        Ok(Some(job)) => return job_response(job),
        Ok(None) => {}
        Err(error) => return availability_error(&e3_key, &error),
    }

    // Reserve a global slot before the service can admit work that may spend relay funds. The
    // guard owns this request's reservation and returns it on any path that admits nothing.
    let Ok(reservation) = limiter.try_reserve_global() else {
        warn!("Rate limit (global) refused a broadcast from {caller}");
        return HttpResponse::TooManyRequests()
            .json(failed("The relay is busy, please try again shortly"));
    };

    // The service commits the reservation in the step that writes the durable job and returns
    // it on every path that admits nothing. Committing here, after the await, would let a
    // client that closes the connection mid-stage cancel this handler and release quota for a
    // job the background worker still holds.
    match availability
        .stage_input(
            &e3_key,
            encoded_proof,
            vote.send_from_wallet,
            Some(reservation),
        )
        .await
    {
        Ok(staged) => job_response(staged.view),
        Err(error) => availability_error(&e3_key, &error),
    }
}

/// Stage a ciphertext of a remote-program round and attest that this server holds it.
///
/// The remote contract verifies the ballot proof, so the server does not: it checks the staging
/// pass (some registered slot sent this request, once), the bytes against the commitment the voter
/// proves and the round against its program and window, keeps the bytes, and signs. Each caller is
/// limited like a broadcast, because a staged ciphertext takes storage until its round ends.
async fn stage_remote_input(
    request: HttpRequest,
    data: web::Json<RemoteInputSubmission>,
    availability: web::Data<AvailabilityService>,
) -> impl Responder {
    if !CONFIG.is_aztec() {
        return HttpResponse::NotFound().finish();
    }
    // The caller's window was charged before the body was read (`voting_window`).
    let caller = identify(&request, CONFIG.trust_proxy_headers);

    let submission = data.into_inner();
    let e3_id = match e3_id_to_u256(&submission.round_id) {
        Ok(e3_id) => e3_id,
        Err(e) => return HttpResponse::BadRequest().json(e.to_string()),
    };
    let e3_key = e3_id.to_string();
    let Ok(ciphertext) = hex::decode(
        submission
            .ciphertext
            .strip_prefix("0x")
            .unwrap_or(&submission.ciphertext),
    ) else {
        return HttpResponse::BadRequest().json(failed("Invalid hex ciphertext"));
    };
    let Ok(commitment) = B256::from_str(&submission.ciphertext_commitment) else {
        return HttpResponse::BadRequest().json(failed("Invalid ciphertext commitment"));
    };
    let Ok(slot) = parse_slot_address(&submission.slot) else {
        return HttpResponse::BadRequest().json(failed("Invalid slot address"));
    };
    let ciphertext_hash = keccak256(&ciphertext);
    info!("[e3_id={e3_key}] Staging a remote input");
    match availability
        .stage_remote_input(RemoteInputRequest {
            e3_id: e3_key.clone(),
            slot: slot.into(),
            ciphertext,
            commitment,
            parent_index_plus_one: submission.parent_index_plus_one,
            staging_pass: submission.staging_pass,
            caller,
        })
        .await
    {
        Ok(attestation) => HttpResponse::Ok().json(RemoteInputAttestation {
            input_id: encode_prefixed(attestation.input_id),
            encrypted_vote_hash: encode_prefixed(ciphertext_hash),
            expires_at: attestation.expires_at,
            signature: encode_prefixed(attestation.signature),
            signer: attestation.signer.to_string(),
        }),
        Err(error) => availability_error(&e3_key, &error),
    }
}

/// Where to submit a staged input: the remote chain, its contract, and the address that signs
/// the attestation. 404 when this server serves the L1 program.
async fn remote_input_config(availability: web::Data<AvailabilityService>) -> impl Responder {
    let (Some((signer, public_key)), Some(_), Ok(contract), Some(staging_max_requests)) = (
        availability.remote_signer(),
        CONFIG.aztec_node_url.as_deref(),
        CONFIG.aztec_contract(),
        availability.staging_max_requests(),
    ) else {
        return HttpResponse::NotFound().finish();
    };
    HttpResponse::Ok().json(RemoteInputConfig {
        kind: match CONFIG.program_kind {
            ProgramKind::AztecVotes => "aztec-votes",
            ProgramKind::AztecList => "aztec-list",
            ProgramKind::AztecGated => "aztec-gated",
            ProgramKind::Aztec | ProgramKind::Crisp => "aztec",
        }
        .to_string(),
        chain_id: CONFIG.chain_id,
        program: CONFIG.e3_program_address.clone(),
        // The server's own node URL can carry a paid plan's key: only the one named public is served.
        aztec_node_url: CONFIG
            .aztec_public_node_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_owned),
        aztec_contract: encode_prefixed(contract),
        signer: signer.to_string(),
        signer_public_key: encode_prefixed(public_key),
        staging_max_requests,
    })
}

async fn get_availability_status(
    job_id: web::Path<String>,
    availability: web::Data<AvailabilityService>,
) -> impl Responder {
    match availability.refreshed_view(&job_id).await {
        Ok(Some(job)) => HttpResponse::Ok().json(job),
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error!(
                "Failed to read availability job {}: {error}",
                job_id.as_str()
            );
            HttpResponse::ServiceUnavailable()
                .body("Availability status is temporarily unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::server::{
        app_data::AppData,
        database::SledDB,
        models::{CensusMode, CreditMode, CustomParams},
        rate_limit::ChainRateLimiter,
    };
    use actix_web::{http::StatusCode, test, web, App};
    use alloy_primitives::{keccak256, Address, U256};
    use e3_sdk::indexer::SharedStore;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    /// What a party that proves the cover is told, by status: 425 while the round is not ready, 409
    /// when it cannot be covered or its root moved, 422 for a seal the verifier refuses.
    #[actix_web::test]
    async fn the_cover_routes_answer_with_the_status_that_says_what_to_do() {
        use crate::server::data_availability::CoverAccessError::*;
        let status =
            |error| super::cover_access_error(alloy::primitives::U256::from(1), error).status();
        assert_eq!(status(Unavailable), StatusCode::NOT_FOUND);
        assert_eq!(
            status(NotReady {
                reason: "x".to_owned(),
                missing: vec![3]
            })
            .as_u16(),
            425
        );
        assert_eq!(status(Blocked("x".to_owned())), StatusCode::CONFLICT);
        assert_eq!(
            status(BadSeal("x".to_owned())),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(status(Busy), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            status(Failed(anyhow::anyhow!("the node is down"))),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// A request turned away to ration the server's work is 429 with the reason, not the 503 of a
    /// failing service, and the pass it carried was not spent.
    #[actix_web::test]
    async fn a_rationed_staging_is_answered_with_429_and_its_reason() {
        let throttled = crate::server::data_availability::throttle("try again shortly");
        let response = super::availability_error("5", &throttled);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value = serde_json::from_slice(
            &actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["message"], "try again shortly");

        let failing = anyhow::anyhow!("the node is down");
        assert_eq!(
            super::availability_error("5", &failing).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// The selection route reads the input from the JSON body and answers in the documented
    /// shape. A round this server has no record of is 404, and a malformed field is 400.
    #[actix_web::test]
    async fn the_selection_route_reads_the_input_from_the_body() {
        let store = SharedStore::new(Arc::new(RwLock::new(
            SledDB::from_db(sled::Config::new().temporary(true).open().unwrap()).unwrap(),
        )));
        let data = AppData::new(store);
        data.e3("5")
            .initialize_round(
                CustomParams {
                    token_address: "0x0000000000000000000000000000000000000001".to_owned(),
                    balance_threshold: "1".to_owned(),
                    num_options: "2".to_owned(),
                    credit_mode: CreditMode::Constant,
                    credits: Some("1".to_owned()),
                    census_mode: CensusMode::Token,
                    voting_power_divisor: "0".to_owned(),
                },
                Address::ZERO,
                "requester".to_owned(),
                100,
                100,
                1,
            )
            .await
            .unwrap();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(data))
                .app_data(web::Data::new(ChainRateLimiter::with_trust(false)))
                .configure(super::super::setup_routes),
        )
        .await;
        let request = |round_id: &str, encrypted_vote_hash: &str| {
            test::TestRequest::post()
                .uri("/voting/selection")
                .set_json(json!({
                    "round_id": round_id,
                    "slot_address": format!("0x{}", "77".repeat(20)),
                    "encrypted_vote_commitment": format!("0x{}", "11".repeat(32)),
                    "encrypted_vote_hash": encrypted_vote_hash,
                    "parent_index_plus_one": 0,
                }))
                .to_request()
        };
        let hash = format!("0x{}", "22".repeat(32));

        let response = test::call_service(&app, request("5", &hash)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = test::read_body_json(response).await;
        assert_eq!(
            body,
            json!({ "status": "not_indexed", "index": null, "head_index": null, "reason": null })
        );

        let unknown_round = test::call_service(&app, request("6", &hash)).await;
        assert_eq!(unknown_round.status(), StatusCode::NOT_FOUND);
        let malformed_hash = test::call_service(&app, request("5", "0x1234")).await;
        assert_eq!(malformed_hash.status(), StatusCode::BAD_REQUEST);
    }

    /// The caller's window is charged before the body is read: a caller over its window is refused
    /// without its body being buffered or parsed, which is what keeps a few connections that each
    /// send megabytes from using up the host's memory.
    #[actix_web::test]
    async fn the_voting_window_is_charged_before_the_body_is_read() {
        use crate::server::rate_limit::RateLimiter;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static REACHED: AtomicUsize = AtomicUsize::new(0);
        async fn handler(_: web::Json<serde_json::Value>) -> actix_web::HttpResponse {
            REACHED.fetch_add(1, Ordering::SeqCst);
            actix_web::HttpResponse::Ok().finish()
        }
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(RateLimiter::with_limits(2, 100)))
                .app_data(web::Data::new(ChainRateLimiter::with_trust(false)))
                .service(
                    web::resource("/staging")
                        .app_data(crate::server::payloads::staging_json())
                        .wrap(actix_web::middleware::from_fn(super::voting_window))
                        .route(web::post().to(handler)),
                ),
        )
        .await;
        let post = |body: Vec<u8>| {
            test::TestRequest::post()
                .uri("/staging")
                .peer_addr("203.0.113.9:1111".parse().unwrap())
                .insert_header(("content-type", "application/json"))
                .set_payload(body)
                .to_request()
        };
        for _ in 0..2 {
            let response = test::call_service(&app, post(b"{}".to_vec())).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        // Over the window, with a body that is not JSON at all: refused as a rate limit, not as a
        // parse failure, and the handler is not reached.
        let response = test::call_service(&app, post(vec![b'x'; 1 << 20])).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(REACHED.load(Ordering::SeqCst), 2);
        // Another caller has its own window.
        let other = test::TestRequest::post()
            .uri("/staging")
            .peer_addr("203.0.113.10:1111".parse().unwrap())
            .insert_header(("content-type", "application/json"))
            .set_payload(b"{}".to_vec())
            .to_request();
        assert_eq!(
            test::call_service(&app, other).await.status(),
            StatusCode::OK
        );
    }

    /// A ciphertext is served by its hash and round as soon as the server attested it: the Aztec
    /// epoch that proves the input is not waited for, so a client can tell a slot's head from one
    /// it merely cannot read yet. Only the round that staged it, and only bytes of that hash.
    #[actix_web::test]
    async fn a_staged_ciphertext_is_served_by_round_and_hash_at_once() {
        use crate::server::data_availability::tests::{default_relay, test_service_on};
        let db = sled::Config::new().temporary(true).open().unwrap();
        let service = test_service_on(&db, 1 << 30, default_relay());
        let bytes = vec![0x5a; 4_000];
        let hash = keccak256(&bytes);
        service
            .admit_remote_object(U256::from(5), hash, &bytes, 100)
            .unwrap();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(service))
                .app_data(web::Data::new(ChainRateLimiter::with_trust(false)))
                .configure(super::setup_routes),
        )
        .await;
        let get = |uri: String| {
            test::TestRequest::get()
                .uri(&uri)
                .peer_addr("203.0.113.9:1111".parse().unwrap())
                .to_request()
        };
        let served =
            test::call_service(&app, get(format!("/availability/objects/{hash}?e3_id=5"))).await;
        assert_eq!(served.status(), StatusCode::OK);
        assert_eq!(test::read_body(served).await.as_ref(), bytes.as_slice());
        // Not by hash alone, and not for another round.
        for uri in [
            format!("/availability/objects/{hash}"),
            format!("/availability/objects/{hash}?e3_id=6"),
            format!("/availability/objects/0x{}?e3_id=5", "11".repeat(32)),
        ] {
            let response = test::call_service(&app, get(uri.clone())).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }
}
