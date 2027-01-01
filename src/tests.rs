use super::*;
use actix_web::{App, http::StatusCode, test, web};
use std::sync::Mutex;
fn payload(id: &str) -> Vec<u8> {
    serde_json::to_vec(&error_report_model::Report {
        schema_version: 1,
        id: id.into(),
        occurred_at: chrono::Utc::now().to_rfc3339(),
        application: "Wega".into(),
        version: "test".into(),
        platform: "macos-aarch64".into(),
        source: "worker:1".into(),
        diagnostic: diagnostic_event::Diagnostic::error(
            diagnostic_event::Category::Javascript,
            "example\nstack",
            Some("https://example.com/".into()),
        ),
    })
    .unwrap()
}
fn signed(seed: &[u8; 32], client: &str, nonce: &str, time: i64, body: &[u8]) -> test::TestRequest {
    let timestamp = time.to_string();
    let signature = error_auth::sign(seed, client, &timestamp, nonce, body);
    test::TestRequest::post()
        .uri("/v1/errors")
        .insert_header(("X-Wega-Client", client))
        .insert_header(("X-Wega-Timestamp", timestamp))
        .insert_header(("X-Wega-Nonce", nonce))
        .insert_header(("X-Wega-Signature", signature))
        .set_payload(body.to_vec())
}
#[actix_web::test]
async fn approved_client_can_post_but_unknown_clients_tampering_replays_and_revocation_are_rejected()
 {
    let seed = [7; 32];
    let client = "11111111111111111111111111111111";
    let store = store::Store::open(std::path::Path::new(":memory:"), 30).unwrap();
    store
        .enroll(client, &error_auth::public_key(&seed))
        .unwrap();
    let state = web::Data::new(State {
        store: Mutex::new(store),
    });
    let app = test::init_service(
        App::new()
            .app_data(state.clone())
            .app_data(web::PayloadConfig::new(MAX_BODY))
            .configure(routes::configure),
    )
    .await;
    let body = payload("22222222222222222222222222222222");
    let now = chrono::Utc::now().timestamp();
    let nonce = "33333333333333333333333333333333";
    let response =
        test::call_service(&app, signed(&seed, client, nonce, now, &body).to_request()).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response =
        test::call_service(&app, signed(&seed, client, nonce, now, &body).to_request()).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let response = test::call_service(
        &app,
        signed(
            &seed,
            client,
            "44444444444444444444444444444444",
            now,
            &body,
        )
        .to_request(),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "freshly signed delivery retry is idempotent"
    );
    let response = test::call_service(
        &app,
        signed(
            &[8; 32],
            client,
            "55555555555555555555555555555555",
            now,
            &body,
        )
        .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test::call_service(
        &app,
        signed(
            &seed,
            "99999999999999999999999999999999",
            "66666666666666666666666666666666",
            now,
            &body,
        )
        .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test::call_service(
        &app,
        signed(
            &seed,
            client,
            "77777777777777777777777777777777",
            now - 1000,
            &body,
        )
        .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let request = signed(
        &seed,
        client,
        "88888888888888888888888888888888",
        now,
        &body,
    )
    .set_payload(payload("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
    .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::FORBIDDEN
    );
    state.store.lock().unwrap().revoke(client).unwrap();
    assert_eq!(
        test::call_service(
            &app,
            signed(
                &seed,
                client,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                now,
                &body
            )
            .to_request()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(state.store.lock().unwrap().export(100).unwrap().len(), 1);
}
#[actix_web::test]
async fn missing_headers_invalid_schema_and_oversized_payloads_do_not_reach_storage() {
    let seed = [3; 32];
    let client = "11111111111111111111111111111111";
    let store = store::Store::open(std::path::Path::new(":memory:"), 30).unwrap();
    store
        .enroll(client, &error_auth::public_key(&seed))
        .unwrap();
    let state = web::Data::new(State {
        store: Mutex::new(store),
    });
    let app = test::init_service(
        App::new()
            .app_data(state.clone())
            .app_data(web::PayloadConfig::new(MAX_BODY))
            .configure(routes::configure),
    )
    .await;
    assert_eq!(
        test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/v1/errors")
                .set_payload("{}")
                .to_request()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let now = chrono::Utc::now().timestamp();
    let nonce = "33333333333333333333333333333333";
    assert_eq!(
        test::call_service(&app, signed(&seed, client, nonce, now, b"{}").to_request())
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        test::call_service(
            &app,
            signed(&seed, client, nonce, now, &vec![b'x'; MAX_BODY + 1]).to_request()
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(state.store.lock().unwrap().export(100).unwrap().len(), 0);
}
#[actix_web::test]
async fn health_has_no_enrollment_or_public_admin_side_effects() {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(State {
                store: Mutex::new(
                    store::Store::open(std::path::Path::new(":memory:"), 30).unwrap(),
                ),
            }))
            .configure(routes::configure),
    )
    .await;
    assert_eq!(
        test::call_service(&app, test::TestRequest::get().uri("/healthz").to_request())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/enroll")
                .set_payload("{}")
                .to_request()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
}

#[actix_web::test]
async fn durable_storage_keeps_enrollment_nonce_and_idempotency_across_restart() {
    use crate::store::Acceptance;
    let path = std::env::temp_dir().join(format!(
        "wega-collector-test-{}-{}.sqlite",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap()
    ));
    let client = "11111111111111111111111111111111";
    let body = payload("22222222222222222222222222222222");
    let report = serde_json::from_slice(&body).unwrap();
    let now = chrono::Utc::now().timestamp();
    {
        let mut store = store::Store::open(&path, 1).unwrap();
        store
            .enroll(client, &error_auth::public_key(&[7; 32]))
            .unwrap();
        assert_eq!(
            store.accept(client, "first", now, &report, &body).unwrap(),
            Acceptance::New
        );
    }
    {
        let mut store = store::Store::open(&path, 1).unwrap();
        assert!(store.key(client).unwrap().is_some());
        assert_eq!(
            store.accept(client, "first", now, &report, &body).unwrap(),
            Acceptance::Replay
        );
        assert_eq!(
            store.accept(client, "retry", now, &report, &body).unwrap(),
            Acceptance::Duplicate
        );
        let mut changed: error_report_model::Report = report.clone();
        changed.diagnostic.message = "different body".into();
        assert_eq!(
            store
                .accept(
                    client,
                    "conflict",
                    now,
                    &changed,
                    &serde_json::to_vec(&changed).unwrap()
                )
                .unwrap(),
            Acceptance::Conflict
        );
        let export: serde_json::Value =
            serde_json::from_str(&store.export(100).unwrap()[0]).unwrap();
        assert_eq!(export["client_id"], client);
        assert_eq!(export["report"]["id"], report.id);
        store.revoke(client).unwrap();
    }
    {
        let mut store = store::Store::open(&path, 1).unwrap();
        assert!(store.key(client).unwrap().is_none());
        let mut next = report.clone();
        next.id = "33333333333333333333333333333333".into();
        let bytes = serde_json::to_vec(&next).unwrap();
        assert_eq!(
            store
                .accept(client, "later", now + 86401, &next, &bytes)
                .unwrap(),
            Acceptance::New
        );
        assert_eq!(
            store.export(100).unwrap().len(),
            1,
            "expired reports are pruned"
        );
    }
    std::fs::remove_file(path).unwrap();
}

const CLIENT: &str = "11111111111111111111111111111111";
const SEED: [u8; 32] = [7; 32];
fn enrolled(path: &std::path::Path) -> web::Data<State> {
    let store = store::Store::open(path, 30).unwrap();
    store
        .enroll(CLIENT, &error_auth::public_key(&SEED))
        .unwrap();
    web::Data::new(State {
        store: Mutex::new(store),
    })
}
/// The answer to one request.
async fn post(state: &web::Data<State>, request: test::TestRequest) -> StatusCode {
    let app = test::init_service(
        App::new()
            .app_data(state.clone())
            .app_data(web::PayloadConfig::new(MAX_BODY))
            .configure(routes::configure),
    )
    .await;
    test::call_service(&app, request.to_request())
        .await
        .status()
}
fn stored(state: &web::Data<State>) -> usize {
    state.store.lock().unwrap().export(100).unwrap().len()
}

#[actix_web::test]
async fn a_body_is_parsed_only_after_its_signature_is_verified() {
    let state = enrolled(std::path::Path::new(":memory:"));
    let now = chrono::Utc::now().timestamp();
    let nonce = "33333333333333333333333333333333";
    // The parser answers 400 to this body, so any other answer was given before parsing.
    let broken = b"{\"schema_version\":";
    let unsigned = test::TestRequest::post()
        .uri("/v1/errors")
        .set_payload(&broken[..]);
    assert_eq!(post(&state, unsigned).await, StatusCode::UNAUTHORIZED);
    let wrong_key = signed(&[8; 32], CLIENT, nonce, now, broken);
    assert_eq!(post(&state, wrong_key).await, StatusCode::FORBIDDEN);
    let other_body = signed(&SEED, CLIENT, nonce, now, b"{}").set_payload(&broken[..]);
    assert_eq!(post(&state, other_body).await, StatusCode::FORBIDDEN);
    let valid = signed(&SEED, CLIENT, nonce, now, broken);
    assert_eq!(post(&state, valid).await, StatusCode::BAD_REQUEST);
    assert_eq!(stored(&state), 0);
}

#[actix_web::test]
async fn deeply_nested_json_is_refused_without_exhausting_the_stack() {
    let state = enrolled(std::path::Path::new(":memory:"));
    let now = chrono::Utc::now().timestamp();
    let depth = MAX_BODY / 4;
    let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let report = String::from_utf8(payload("22222222222222222222222222222222")).unwrap();
    let bodies = [
        nested.clone(),
        "[".repeat(MAX_BODY),
        report.replacen("\"Wega\"", &nested, 1),
        report.replacen('{', &format!("{{\"extra\":{nested},"), 1),
    ];
    for (index, body) in bodies.iter().enumerate() {
        let nonce = format!("{index:032x}");
        let request = signed(&SEED, CLIENT, &nonce, now, body.as_bytes());
        assert_eq!(
            post(&state, request).await,
            StatusCode::BAD_REQUEST,
            "body {index}"
        );
    }
    assert_eq!(stored(&state), 0);
}

#[actix_web::test]
async fn a_locked_database_answers_unavailable_and_the_retry_is_stored() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("errors.sqlite");
    let state = enrolled(&path);
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let now = chrono::Utc::now().timestamp();
    let nonce = "33333333333333333333333333333333";
    let body = payload("22222222222222222222222222222222");
    let request = || signed(&SEED, CLIENT, nonce, now, &body);
    assert_eq!(
        post(&state, request()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(stored(&state), 0);
    other.execute_batch("ROLLBACK").unwrap();
    // The failed attempt did not use up the nonce.
    assert_eq!(post(&state, request()).await, StatusCode::ACCEPTED);
}

#[::core::prelude::v1::test]
fn reports_are_kept_for_exactly_the_configured_days() {
    for (configured, days) in [(30, 30), (0, 1), (-5, 1), (9999, 365)] {
        let mut store = store::Store::open(std::path::Path::new(":memory:"), configured).unwrap();
        let (start, limit) = (1_000_000_000, days * 86400);
        let mut accept = |id: &str, now: i64| {
            let body = payload(id);
            let report = serde_json::from_slice(&body).unwrap();
            store.accept(CLIENT, id, now, &report, &body).unwrap();
            store.export(100).unwrap().len()
        };
        assert_eq!(accept("22222222222222222222222222222222", start), 1);
        assert_eq!(
            accept("33333333333333333333333333333333", start + limit),
            2,
            "{configured}"
        );
        assert_eq!(
            accept("44444444444444444444444444444444", start + limit + 1),
            2,
            "{configured}"
        );
    }
}

#[::core::prelude::v1::test]
fn a_nonce_is_remembered_for_as_long_as_its_signature_can_be_valid() {
    use crate::store::Acceptance;
    let mut store = store::Store::open(std::path::Path::new(":memory:"), 30).unwrap();
    let body = payload("22222222222222222222222222222222");
    let report = serde_json::from_slice(&body).unwrap();
    let start = 1_000_000_000;
    let mut accept = |now| store.accept(CLIENT, "nonce", now, &report, &body).unwrap();
    assert_eq!(accept(start), Acceptance::New);
    // A timestamp may be 300 s ahead and stays valid for 300 s after it.
    assert_eq!(accept(start + 600), Acceptance::Replay);
    assert_eq!(accept(start + 601), Acceptance::Duplicate);
}
