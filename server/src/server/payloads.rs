// SPDX-License-Identifier: LGPL-3.0-only

use actix_web::web;

// Allow a maximum-size hex-encoded DA object plus its proof and envelope.
// Retain Actix's smaller default JSON limit on ordinary read endpoints.
const ENCRYPTED_JSON_LIMIT: usize = 4 * e3_data_availability::MAX_OBJECT_BYTES;

pub fn encrypted_json() -> web::JsonConfig {
    web::JsonConfig::default().limit(ENCRYPTED_JSON_LIMIT)
}

// A staged ciphertext or a broadcast vote: one maximum-size object as hex, and the pass or proof
// and the envelope around it. The route's caller window is checked before this much is read.
const STAGING_JSON_LIMIT: usize = 2 * e3_data_availability::MAX_OBJECT_BYTES + 64 * 1024;

pub fn staging_json() -> web::JsonConfig {
    web::JsonConfig::default().limit(STAGING_JSON_LIMIT)
}

// The read routes take a round id or an address: nothing near actix's 2 MiB default.
const READ_JSON_LIMIT: usize = 16 * 1024;

pub fn read_json() -> web::JsonConfig {
    web::JsonConfig::default().limit(READ_JSON_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{http::StatusCode, test, App, HttpResponse};

    async fn accept(_: web::Json<serde_json::Value>) -> HttpResponse {
        HttpResponse::Ok().finish()
    }

    #[actix_web::test]
    async fn staging_and_read_limits_fit_their_payloads() {
        let app = test::init_service(
            App::new()
                .service(
                    web::resource("/staging")
                        .app_data(staging_json())
                        .route(web::post().to(accept)),
                )
                .service(
                    web::resource("/read")
                        .app_data(read_json())
                        .route(web::post().to(accept)),
                ),
        )
        .await;
        let status = |uri: &str, size: usize| {
            let request = test::TestRequest::post()
                .uri(uri)
                .set_json(serde_json::json!({ "ciphertext": "a".repeat(size) }))
                .to_request();
            async { test::call_service(&app, request).await.status() }
        };
        // A maximum-size object as hex, with a proof of 16 KiB as hex around it.
        assert_eq!(
            status(
                "/staging",
                2 * e3_data_availability::MAX_OBJECT_BYTES + 40_000
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            status("/staging", 4 * e3_data_availability::MAX_OBJECT_BYTES).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(status("/read", 1_000).await, StatusCode::OK);
        assert_eq!(status("/read", 20_000).await, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[actix_web::test]
    async fn encrypted_payload_limit_is_bounded_and_route_local() {
        let app = test::init_service(
            App::new()
                .service(
                    web::resource("/encrypted")
                        .app_data(encrypted_json())
                        .route(web::post().to(accept)),
                )
                .route("/read", web::post().to(accept)),
        )
        .await;
        let payload =
            serde_json::json!({"ciphertext": "ab".repeat(e3_data_availability::MAX_OBJECT_BYTES)});
        let accepted = test::TestRequest::post()
            .uri("/encrypted")
            .set_json(&payload)
            .to_request();
        assert_eq!(
            test::call_service(&app, accepted).await.status(),
            StatusCode::OK
        );
        let ordinary = test::TestRequest::post()
            .uri("/read")
            .set_json(&payload)
            .to_request();
        assert_eq!(
            test::call_service(&app, ordinary).await.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let oversized = test::TestRequest::post()
            .uri("/encrypted")
            .set_json(serde_json::json!({"ciphertext": "a".repeat(ENCRYPTED_JSON_LIMIT)}))
            .to_request();
        assert_eq!(
            test::call_service(&app, oversized).await.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
