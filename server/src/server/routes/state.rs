// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use std::{fmt::Debug, future::Future, str::FromStr};

use crate::server::{
    app_data::AppData,
    data_availability::{AvailabilityJobView, AvailabilityService, OutputAcceptance},
    models::{
        canonical_e3_id, GetRoundRequest, PreviousCiphertextRequest, PreviousCiphertextResponse,
        RoundRequestWithRequester, WebhookPayload,
    },
    rate_limit::ChainRateLimiter,
};
use actix_web::{
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    http::StatusCode,
    middleware::{from_fn, Next},
    web, HttpResponse, Responder,
};
use alloy::primitives::Address;
use log::{error, info};
use serde::Serialize;

use super::{
    chain::{admit, too_many_requests},
    json_message,
};

/// Upstream reads performed before a new aggregate-output job is admitted.
const OUTPUT_CALLBACK_READ_COST: usize = 6;
/// A slot's head, and a walk over every round of the index.
const PREVIOUS_CIPHERTEXT_READ_COST: usize = 2;
const ALL_ROUNDS_READ_COST: usize = 5;
/// The longest part of the program server's failure text that is logged.
const FAILURE_LOG_CHARS: usize = 200;

/// Text from a caller, bounded and escaped, for a log line: control characters and quotes cannot
/// start a line of their own or forge a journal entry.
fn loggable(text: &str, max_chars: usize) -> String {
    text.chars()
        .take(max_chars)
        .flat_map(char::escape_debug)
        .collect()
}

/// The program server's callback, before its body is read. It reaches the server through the
/// tunnel on loopback: a request that came through the reverse proxy (which sets `X-Forwarded-For`
/// on everything it forwards) is somebody else, and is told there is no such route. The rest is
/// charged to its caller, so the body of an unauthenticated route is not read for free.
async fn callback_guard<B: MessageBody + 'static>(
    request: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    let proxied = request.headers().contains_key("x-forwarded-for")
        || request.headers().contains_key("forwarded");
    if proxied
        && request
            .app_data::<web::Data<super::CallbackPolicy>>()
            .is_some_and(|policy| policy.loopback_only)
    {
        return Ok(request
            .into_response(HttpResponse::NotFound().finish())
            .map_into_right_body());
    }
    if let Some(limiter) = request.app_data::<web::Data<ChainRateLimiter>>() {
        if let Err((caller, cost)) = admit(request.request(), limiter, OUTPUT_CALLBACK_READ_COST) {
            let response = too_many_requests(&caller, cost, "/state/add-result");
            return Ok(request.into_response(response).map_into_right_body());
        }
    }
    next.call(request)
        .await
        .map(ServiceResponse::map_into_left_body)
}

/// The cheap reads of the round index: a caller window each, and a small JSON body.
async fn charged_read<B: MessageBody + 'static>(
    request: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    if let Some(limiter) = request.app_data::<web::Data<ChainRateLimiter>>() {
        let cost = if request.path().ends_with("/all") {
            ALL_ROUNDS_READ_COST
        } else {
            PREVIOUS_CIPHERTEXT_READ_COST
        };
        if let Err((caller, cost)) = admit(request.request(), limiter, cost) {
            let response = too_many_requests(&caller, cost, request.path());
            return Ok(request.into_response(response).map_into_right_body());
        }
    }
    next.call(request)
        .await
        .map(ServiceResponse::map_into_left_body)
}

pub fn setup_routes(config: &mut web::ServiceConfig) {
    config.service(
        web::scope("/state")
            .app_data(crate::server::payloads::read_json())
            .route("/result", web::post().to(get_round_result))
            .service(
                web::resource("/all")
                    .wrap(from_fn(charged_read))
                    .route(web::post().to(get_all_round_results)),
            )
            .route("/lite", web::post().to(get_round_state_lite))
            // The handler verifies the compute proof on Ethereum before it creates an Avail job.
            // Valid retries are idempotent, so this endpoint needs no separate caller identity.
            .service(
                web::resource("/add-result")
                    .app_data(crate::server::payloads::encrypted_json())
                    .wrap(from_fn(callback_guard))
                    .route(web::post().to(handle_program_server_result)),
            )
            .route("/token-holders", web::post().to(get_token_holders_hashes))
            .route(
                "/eligible-addresses",
                web::post().to(handle_get_eligible_addresses),
            )
            .service(
                web::resource("/previous-ciphertext")
                    .wrap(from_fn(charged_read))
                    .route(web::post().to(handle_get_previous_ciphertext)),
            ),
    );
}

/// The canonical round id, or the 400 plain-text answer for a malformed one.
fn round_id(raw: &str) -> Result<String, HttpResponse> {
    canonical_e3_id(raw).map_err(|e| HttpResponse::BadRequest().body(e.to_string()))
}

/// 200 for a finished job, 202 while it is still in progress.
pub(super) fn job_response(view: AvailabilityJobView) -> HttpResponse {
    if view.status == "success" {
        HttpResponse::Ok().json(view)
    } else {
        HttpResponse::Accepted().json(view)
    }
}

/// Answer a store read of one round: 200 with the value, `missing` when the store has none, and
/// a logged 500 with `failure` as the plain-text body when the read fails.
async fn respond<T: Serialize, E: Debug>(
    read: Result<Option<T>, E>,
    e3_id: &str,
    failure: &'static str,
    missing: impl Future<Output = HttpResponse>,
) -> HttpResponse {
    match read {
        Ok(Some(value)) => HttpResponse::Ok().json(value),
        Ok(None) => missing.await,
        Err(e) => {
            error!("{failure} for round {e3_id}: {e:?}");
            HttpResponse::InternalServerError().body(failure)
        }
    }
}

/// The answer for a round this server has no record of.
///
/// 404, not 500: the request was well formed and the server is fine. The id may not exist, or the
/// indexer may not have written it yet, and both frontends poll this once per block while a
/// committee forms. It is not 204 either: the SDK parses every 2xx body, so an empty success
/// would fail inside `response.json()` instead of giving the caller a status to branch on.
fn round_not_found(e3_id: &str) -> HttpResponse {
    json_message(StatusCode::NOT_FOUND, format!("No state for round {e3_id}"))
}

/// The round is indexed, but verified public-key bytes are not available.
///
/// Same status as an unknown round, never the same message: one means the request was never
/// seen, the other means the byte publication has not arrived or did not verify. `KeyPublished`
/// on chain is not sufficient because that stage records the proof-backed commitment before the
/// byte event.
async fn round_state_pending(store: &web::Data<AppData>, e3_id: &str) -> HttpResponse {
    match store.e3(e3_id).has_crisp_record().await {
        Ok(true) => json_message(
            StatusCode::NOT_FOUND,
            format!(
                "Round {e3_id} is indexed, but verified committee public-key bytes are not \
                 available, so there is no state to serve. KeyPublished on chain confirms only \
                 the commitment. Check the byte-publication event and the on-chain failure state."
            ),
        ),
        Ok(false) => round_not_found(e3_id),
        // A store failure is not an absent round: a 404 would tell a caller that a round it can
        // see on chain does not exist here.
        Err(e) => {
            error!("Error checking whether round {e3_id} is recorded: {e:?}");
            HttpResponse::InternalServerError().body("Failed to get E3 state")
        }
    }
}

/// The ciphertext a slot currently holds, for every ballot and not only masks, and the tree index
/// of that entry.
///
/// This is the end of the slot's chain of usable entries, not the newest entry published: an
/// entry whose bytes do not reproduce its commitment is never selected by the Secure Process and
/// is never a valid parent, so building on it would drop the client's input from the tally.
async fn handle_get_previous_ciphertext(
    data: web::Json<PreviousCiphertextRequest>,
    store: web::Data<AppData>,
) -> impl Responder {
    let incoming = data.into_inner();
    let e3_id = match round_id(&incoming.round_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    let address = match Address::from_str(&incoming.address) {
        Ok(address) => address,
        Err(e) => {
            error!("Invalid address format: {e:?}");
            return HttpResponse::BadRequest().body("Invalid address format");
        }
    };

    // Whether an entry's bytes reproduce its commitment is decided once, when the indexer stores
    // it, so resolving the chain is a walk over flags.
    let head = store.e3(&e3_id).get_slot_head(address.into()).await;
    respond(
        head.map(|head| {
            head.map(|(ciphertext, index)| PreviousCiphertextResponse { ciphertext, index })
        }),
        &e3_id,
        "Failed to get previous ciphertext",
        async { HttpResponse::NotFound().body("Ciphertext not found") },
    )
    .await
}

/// Webhook callback from the program server.
async fn handle_program_server_result(
    data: web::Json<WebhookPayload>,
    availability: web::Data<AvailabilityService>,
) -> impl Responder {
    match data.into_inner() {
        WebhookPayload::Failed { e3_id, error } => {
            // This callback is not authenticated. A caller must not move durable round state by
            // claiming that the program server failed, and must not write its own lines into the
            // log: only a bounded, escaped excerpt of what it sent is kept.
            let excerpt = loggable(&error, FAILURE_LOG_CHARS);
            let e3_id = loggable(&e3_id, 80);
            error!("The program server reported a failed computation for E3 ID {e3_id} (unauthenticated callback): {excerpt}");
            crate::server::alerts::raise(
                crate::server::alerts::Severity::Warning,
                "compute_failed_callback",
                Some(&e3_id),
                &format!("the program server's callback says the computation failed (unauthenticated): {excerpt}"),
            );
            HttpResponse::Ok().json(format!("Computation failed for E3 ID: {e3_id}"))
        }
        WebhookPayload::Completed {
            e3_id,
            ciphertext,
            ciphertext_commitment,
            proof,
        } => {
            info!(
                "Received program server result for E3 ID: {}, ciphertext len: {}, proof len: {}",
                loggable(&e3_id, 80),
                ciphertext.len(),
                proof.len()
            );

            // In dev mode, proof might be empty
            if ciphertext.is_empty() && proof.is_empty() {
                info!(
                    "Both ciphertext and proof are empty for E3 ID: {} - skipping chain publication",
                    loggable(&e3_id, 80)
                );
                return HttpResponse::Ok().json(format!(
                    "Computation completed for E3 ID: {}",
                    loggable(&e3_id, 80)
                ));
            }

            let Ok(commitment) = <[u8; 32]>::try_from(ciphertext_commitment.as_slice()) else {
                return HttpResponse::BadRequest()
                    .body("ciphertext_commitment must be exactly 32 bytes");
            };

            match availability
                .accept_output(&e3_id, ciphertext, commitment, proof)
                .await
            {
                Ok(OutputAcceptance::Staged(job)) => job_response(job),
                // The compute proof is valid and kept: the output is staged once the availability
                // cover is ready, so the callback is not repeated.
                Ok(OutputAcceptance::Held) => HttpResponse::Accepted().json(serde_json::json!({
                    "status": "awaiting_availability_cover",
                })),
                Err(error) => {
                    error!(
                        "Failed to stage aggregate ciphertext: {}",
                        loggable(&format!("{error}"), 400)
                    );
                    HttpResponse::ServiceUnavailable()
                        .body("Aggregate ciphertext publication is temporarily unavailable")
                }
            }
        }
    }
}

/// The result for one round.
async fn get_round_result(
    data: web::Json<GetRoundRequest>,
    store: web::Data<AppData>,
) -> impl Responder {
    let e3_id = match round_id(&data.round_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    respond(
        store.e3(&e3_id).try_get_web_result_request().await,
        &e3_id,
        "Failed to get E3 state",
        round_state_pending(&store, &e3_id),
    )
    .await
}

/// The results for all rounds, filtered by requester when the request names any.
async fn get_all_round_results(
    data: web::Json<RoundRequestWithRequester>,
    store: web::Data<AppData>,
) -> impl Responder {
    let round_ids = match store.current_round().get_round_ids().await {
        Ok(ids) => ids,
        Err(e) => {
            error!("Error retrieving round index: {e:?}");
            return HttpResponse::InternalServerError().body("Failed to retrieve round index");
        }
    };

    let requesters = &data.requesters;
    let mut states = Vec::new();
    for e3_id in round_ids {
        match store.e3(&e3_id).try_get_web_result_request().await {
            Ok(Some(w)) if requesters.is_empty() || requesters.contains(&w.requester) => {
                states.push(w)
            }
            Ok(Some(_)) => {}
            Ok(None) => info!("Round {e3_id} has no verified public-key bytes yet; skipping it"),
            Err(error) => {
                error!("Could not read round {e3_id} from the store: {error:?}");
                return HttpResponse::InternalServerError().body("Failed to retrieve round state");
            }
        }
    }

    HttpResponse::Ok().json(states)
}

/// The lightweight state of one round.
async fn get_round_state_lite(
    data: web::Json<GetRoundRequest>,
    store: web::Data<AppData>,
) -> impl Responder {
    let e3_id = match round_id(&data.round_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    respond(
        store.e3(&e3_id).try_get_e3_state_lite().await,
        &e3_id,
        "Failed to get E3 state",
        round_state_pending(&store, &e3_id),
    )
    .await
}

/// The hashes of a round's token holders. Each hash is `hash(address, token balance)`.
async fn get_token_holders_hashes(
    data: web::Json<GetRoundRequest>,
    store: web::Data<AppData>,
) -> impl Responder {
    let e3_id = match round_id(&data.round_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    respond(
        store.e3(&e3_id).try_get_token_holder_hashes().await,
        &e3_id,
        "Failed to get token holders hashes",
        async { round_not_found(&e3_id) },
    )
    .await
}

/// The addresses eligible to vote in a round, with their balances.
async fn handle_get_eligible_addresses(
    data: web::Json<GetRoundRequest>,
    store: web::Data<AppData>,
) -> impl Responder {
    let e3_id = match round_id(&data.round_id) {
        Ok(e3_id) => e3_id,
        Err(response) => return response,
    };
    respond(
        store.e3(&e3_id).try_get_eligible_addresses().await,
        &e3_id,
        "Failed to get eligible addresses",
        async { round_not_found(&e3_id) },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{test, App};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static REACHED: AtomicUsize = AtomicUsize::new(0);

    async fn handler(_: web::Json<serde_json::Value>) -> HttpResponse {
        REACHED.fetch_add(1, Ordering::SeqCst);
        HttpResponse::Ok().finish()
    }

    /// The program server's callback is for the tunnel: through the reverse proxy (which stamps
    /// `X-Forwarded-For` on everything it forwards) it does not exist, and from the tunnel it is
    /// charged to its caller before its body is read.
    #[actix_web::test]
    async fn the_callback_is_not_served_through_the_proxy_and_is_charged_before_its_body() {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(ChainRateLimiter::with_trust(true)))
                .app_data(web::Data::new(super::super::CallbackPolicy {
                    loopback_only: true,
                }))
                .service(
                    web::resource("/add-result")
                        .wrap(from_fn(callback_guard))
                        .route(web::post().to(handler)),
                ),
        )
        .await;
        let tunnel = || {
            test::TestRequest::post()
                .uri("/add-result")
                .peer_addr("127.0.0.1:5000".parse().unwrap())
                .insert_header(("content-type", "application/json"))
                .set_payload(b"{}".to_vec())
        };
        // Through the proxy: no such route, however valid the request.
        let proxied = tunnel()
            .insert_header(("X-Forwarded-For", "198.51.100.4"))
            .to_request();
        assert_eq!(
            test::call_service(&app, proxied).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(REACHED.load(Ordering::SeqCst), 0);

        // From the tunnel: charged `OUTPUT_CALLBACK_READ_COST` a call against a window of 1,200.
        for _ in 0..1_200 / OUTPUT_CALLBACK_READ_COST {
            assert_eq!(
                test::call_service(&app, tunnel().to_request())
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        let junk = tunnel().set_payload(vec![b'x'; 1 << 20]).to_request();
        assert_eq!(
            test::call_service(&app, junk).await.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "refused as a rate limit, before its body was parsed"
        );
        assert_eq!(
            REACHED.load(Ordering::SeqCst),
            1_200 / OUTPUT_CALLBACK_READ_COST
        );
    }

    /// What a caller sends cannot start a line of the journal: it is escaped and bounded.
    #[actix_web::test]
    async fn a_callers_text_cannot_forge_a_log_line() {
        let hostile = "7\nCRISP_ALERT {\"severity\":\"page\"}\r\u{1b}[31m";
        let shown = loggable(hostile, 80);
        assert!(!shown.contains('\n') && !shown.contains('\r') && !shown.contains('\u{1b}'));
        assert_eq!(loggable(&"a".repeat(500), 10).len(), 10);
    }
}
