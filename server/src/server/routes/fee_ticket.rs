// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! `POST /voting/remote-input/fee-ticket` and `GET /voting/remote-input/fee-ticket/config`: the
//! routes of the fee ticket issuer (`server::fee_ticket`).
//!
//! These handlers log nothing about a request: not the account, the caller, the tag, the proof or the
//! ticket. A refusal is answered with `{ "error": message }`, and the message names the rule, never
//! the value.

use super::chain::identify;
use crate::server::fee_ticket::{FeeError, FeeTicketService, TicketBody};
use actix_web::{web, HttpRequest, HttpResponse};
use serde_json::json;

/// A registration proof is about 19 KiB as bytes and 38 KiB as hex: room for it and nothing more.
const MAX_BODY_BYTES: usize = 96 * 1024;

pub fn json_config() -> web::JsonConfig {
    web::JsonConfig::default().limit(MAX_BODY_BYTES)
}

fn error(status: actix_web::http::StatusCode, message: &str) -> HttpResponse {
    HttpResponse::build(status).json(json!({ "error": message }))
}

fn no_fee_configuration() -> HttpResponse {
    error(
        actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
        "This server issues no fee tickets",
    )
}

fn answer(failure: &FeeError) -> HttpResponse {
    use actix_web::http::StatusCode;
    let status = match failure {
        FeeError::BadRequest(_) => StatusCode::BAD_REQUEST,
        FeeError::Refused(_) => StatusCode::FORBIDDEN,
        FeeError::Limited(_) => StatusCode::TOO_MANY_REQUESTS,
        FeeError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    error(status, failure.message())
}

/// Issue one ticket for the credential of the request.
pub async fn issue_fee_ticket(
    request: HttpRequest,
    body: web::Json<TicketBody>,
    service: Option<web::Data<FeeTicketService>>,
) -> HttpResponse {
    let Some(service) = service else {
        return no_fee_configuration();
    };
    // The caller is charged to a rate window in memory and goes no further.
    let caller = identify(&request, service.trusts_proxy_headers());
    match service.issue(&caller, &body).await {
        Ok(ticket) => HttpResponse::Ok().json(ticket),
        Err(failure) => answer(&failure),
    }
}

/// The fee payer, L1 chain and rollup version the server issues for.
pub async fn fee_ticket_config(service: Option<web::Data<FeeTicketService>>) -> HttpResponse {
    match service {
        Some(service) => HttpResponse::Ok().json(service.config()),
        None => no_fee_configuration(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::fee_ticket::tests::{cast_service, tag};
    use actix_web::{http::StatusCode, test, App};
    use serde_json::{json, Value};

    fn app_routes(config: &mut web::ServiceConfig) {
        config
            .service(
                web::resource("/voting/remote-input/fee-ticket")
                    .app_data(json_config())
                    .route(web::post().to(issue_fee_ticket)),
            )
            .route(
                "/voting/remote-input/fee-ticket/config",
                web::get().to(fee_ticket_config),
            );
    }

    fn body(account: &str) -> Value {
        json!({ "kind": "cast", "e3Id": "5", "account": account, "tag": format!("{:#x}", tag()) })
    }

    /// A server without `FEE_TICKET_KEY` has no service: both routes are a 503.
    #[actix_web::test]
    async fn a_server_without_fee_configuration_answers_503() {
        let app = test::init_service(App::new().configure(app_routes)).await;
        let post = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/voting/remote-input/fee-ticket")
                .set_json(body(&format!("0x{:064x}", 5)))
                .to_request(),
        )
        .await;
        assert_eq!(post.status(), StatusCode::SERVICE_UNAVAILABLE);
        let get = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/voting/remote-input/fee-ticket/config")
                .to_request(),
        )
        .await;
        assert_eq!(get.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[actix_web::test]
    async fn the_routes_answer_as_the_shared_api_says() {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(cast_service()))
                .configure(app_routes),
        )
        .await;
        let account = format!("0x{:064x}", 0x2222);

        let config: Value = test::call_and_read_body_json(
            &app,
            test::TestRequest::get()
                .uri("/voting/remote-input/fee-ticket/config")
                .to_request(),
        )
        .await;
        assert_eq!(
            config,
            json!({ "fpc": format!("0x{:064x}", 0x1111), "chainId": 11_155_111, "rollupVersion": 2_941_362_139u64 })
        );

        let ticket: Value = test::call_and_read_body_json(
            &app,
            test::TestRequest::post()
                .uri("/voting/remote-input/fee-ticket")
                .set_json(body(&account))
                .to_request(),
        )
        .await;
        assert!(ticket["ticketId"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit()));
        assert_eq!(
            ticket["expiresAt"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                % 600,
            0
        );
        let signature = ticket["signature"].as_str().unwrap();
        assert!(signature.starts_with("0x") && signature.len() == 2 + 128);
        // The limits the transaction must declare, as decimal strings.
        assert_eq!(ticket["maxL2Gas"], "1020000");
        assert_eq!(ticket["maxDaGas"], "1264");

        let refused = |status: StatusCode, request: Value| {
            let app = &app;
            async move {
                let response = test::call_service(
                    app,
                    test::TestRequest::post()
                        .uri("/voting/remote-input/fee-ticket")
                        .set_json(request)
                        .to_request(),
                )
                .await;
                assert_eq!(response.status(), status);
                let body: Value = test::read_body_json(response).await;
                body["error"].as_str().expect("an error message").to_owned()
            }
        };
        // 403 for a credential the server never accepted; the message holds no value.
        let message = refused(StatusCode::FORBIDDEN, json!({
            "kind": "cast", "e3Id": "5", "account": account, "tag": format!("0x{}", "01".repeat(32)),
        }))
        .await;
        assert!(!message.contains("0101"));
        // 400 for a request that is not well formed, including a body that is not the shape.
        refused(StatusCode::BAD_REQUEST, body("0x1234")).await;
        let malformed = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/voting/remote-input/fee-ticket")
                .set_json(json!({ "kind": "cast" }))
                .to_request(),
        )
        .await;
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        // 429 once the pass has had its tickets (the first was issued above).
        for _ in 0..2 {
            test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/voting/remote-input/fee-ticket")
                    .set_json(body(&account))
                    .to_request(),
            )
            .await;
        }
        refused(StatusCode::TOO_MANY_REQUESTS, body(&account)).await;
    }

    /// A proof is about 38 KiB of hex: the route takes it, and refuses a body far past it.
    #[actix_web::test]
    async fn the_body_is_bounded() {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(cast_service()))
                .configure(app_routes),
        )
        .await;
        let mut huge = body(&format!("0x{:064x}", 5));
        huge["proof"] = Value::String("00".repeat(MAX_BODY_BYTES));
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/voting/remote-input/fee-ticket")
                .set_json(huge)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
