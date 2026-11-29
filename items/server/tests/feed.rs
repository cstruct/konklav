mod common;

use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::TestApp;
use futures_util::StreamExt;
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

#[derive(Debug)]
struct SseEvent {
    id: Option<String>,
    event: String,
    data: Value,
}

/// Reads Server-Sent Events from a response, skipping comments.
struct SseReader {
    stream: futures_util::stream::BoxStream<'static, reqwest::Result<bytes_like::Bytes>>,
    buffer: String,
}

mod bytes_like {
    pub type Bytes = axum::body::Bytes;
}

impl SseReader {
    async fn open(url: &str, token: &str, last_event_id: Option<&str>) -> Self {
        let mut request = reqwest::Client::new().get(url).bearer_auth(token);
        if let Some(id) = last_event_id {
            request = request.header("last-event-id", id);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200);
        Self {
            stream: response.bytes_stream().boxed(),
            buffer: String::new(),
        }
    }

    async fn next(&mut self) -> SseEvent {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(end) = self.buffer.find("\n\n") {
                    let block: String = self.buffer.drain(..end + 2).collect();
                    let mut event = SseEvent {
                        id: None,
                        event: "message".into(),
                        data: Value::Null,
                    };
                    let mut data = String::new();
                    for line in block.lines() {
                        if let Some(v) = line.strip_prefix("id:") {
                            event.id = Some(v.trim().to_owned());
                        } else if let Some(v) = line.strip_prefix("event:") {
                            v.trim().clone_into(&mut event.event);
                        } else if let Some(v) = line.strip_prefix("data:") {
                            data.push_str(v.trim());
                        }
                    }
                    if data.is_empty() {
                        continue; // a heartbeat comment
                    }
                    event.data = serde_json::from_str(&data).unwrap();
                    return event;
                }
                let chunk = self.stream.next().await.expect("stream ended").unwrap();
                self.buffer.push_str(&String::from_utf8_lossy(&chunk));
            }
        })
        .await
        .expect("no event within 10s")
    }
}

async fn login(app: &TestApp, email: &str) -> Value {
    app.login(email, PASSWORD).await.body
}

// r[verify feed.sse]
// r[verify feed.notify-hint-only]
#[tokio::test(flavor = "multi_thread")]
async fn streams_events_as_they_happen_and_resumes_by_cursor() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    let email = "ada@example.com";
    app.human(email, PASSWORD).await;
    let url = format!("http://{}/v1/events?kinds=session.changed", running.relying);

    let mut feed = SseReader::open(&url, &service, None).await;
    assert_eq!(feed.next().await.event, "position");
    let first = login(&app, email).await;
    let event = feed.next().await;
    assert_eq!(event.event, "session.changed");
    assert_eq!(event.data["payload"]["session"], first["session_id"]);
    assert_eq!(event.data["payload"]["version"], 1);
    let resume_from = event.id.clone().unwrap();
    assert_eq!(event.data["cursor"].to_string(), resume_from);
    drop(feed);

    // Events written while disconnected arrive after resuming.
    let second = login(&app, email).await;
    let mut feed = SseReader::open(&url, &service, Some(&resume_from)).await;
    let position = feed.next().await;
    assert_eq!(position.event, "position");
    assert_eq!(position.id.as_deref(), Some(resume_from.as_str()));
    let event = feed.next().await;
    assert_eq!(event.data["payload"]["session"], second["session_id"]);
}

/// A stream opened without a cursor starts by naming the head, whatever
/// kinds it filters for, so a consumer knows its place on a quiet feed.
// r[verify feed.sse.position]
#[tokio::test(flavor = "multi_thread")]
async fn streams_start_by_naming_their_position() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    app.human("ada@example.com", PASSWORD).await;
    login(&app, "ada@example.com").await;
    let head = {
        let mut conn = app.db.pool().get().await.unwrap();
        konklav_store::events::head(&mut conn).await.unwrap()
    };
    assert!(head.get() > 0);
    let url = format!("http://{}/v1/events?kinds=tenant.changed", running.relying);
    let mut feed = SseReader::open(&url, &service, None).await;
    let event = feed.next().await;
    assert_eq!(event.event, "position");
    assert_eq!(event.id, Some(head.to_string()));
    assert_eq!(event.data["cursor"], head.get());
}

/// A stream says once when it has sent everything up to the head: at once
/// with nothing to replay, and otherwise after the backlog, at the cursor
/// reached, even when the consumer filtered all of it out.
// r[verify feed.sse.caught-up]
#[tokio::test(flavor = "multi_thread")]
async fn streams_say_when_they_have_caught_up() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    let url = format!("http://{}/v1/events?kinds=tenant.changed", running.relying);
    let mut feed = SseReader::open(&url, &service, None).await;
    let start = feed.next().await;
    assert_eq!(start.event, "position");
    assert_eq!(start.data["payload"]["caught_up"], true, "{:?}", start.data);
    let cursor = start.id.unwrap();
    drop(feed);

    app.human("ada@example.com", PASSWORD).await;
    login(&app, "ada@example.com").await; // session.changed, filtered out
    let head = {
        let mut conn = app.db.pool().get().await.unwrap();
        konklav_store::events::head(&mut conn).await.unwrap()
    };
    let mut feed = SseReader::open(&url, &service, Some(&cursor)).await;
    let start = feed.next().await;
    assert_eq!(start.id, Some(cursor));
    assert!(start.data["payload"].get("caught_up").is_none());
    let caught_up = feed.next().await;
    assert_eq!(caught_up.event, "position");
    assert_eq!(caught_up.id, Some(head.to_string()));
    assert_eq!(caught_up.data["payload"]["caught_up"], true);
}

// r[verify feed.sse.kinds-filter]
#[tokio::test(flavor = "multi_thread")]
async fn filters_by_kind() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    let url = format!("http://{}/v1/events?kinds=tenant.changed", running.relying);
    let mut feed = SseReader::open(&url, &service, None).await;
    assert_eq!(feed.next().await.event, "position");
    app.human("ada@example.com", PASSWORD).await;
    login(&app, "ada@example.com").await; // session.changed, filtered out
    let tenant = uuid::Uuid::now_v7();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    let event = feed.next().await;
    assert_eq!(event.event, "tenant.changed");
    assert_eq!(event.data["payload"]["tenant"], tenant.to_string());
}

// r[verify feed.reset]
// r[verify feed.retention]
#[tokio::test(flavor = "multi_thread")]
async fn resuming_from_a_pruned_cursor_starts_with_a_reset() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    app.human("ada@example.com", PASSWORD).await;
    login(&app, "ada@example.com").await;
    {
        let mut conn = app.db.pool().get().await.unwrap();
        let pruned = konklav_store::events::prune_before(
            &mut conn,
            chrono::Utc::now() + chrono::Duration::seconds(1),
            1000,
        )
        .await
        .unwrap();
        assert!(pruned > 1);
        let watermark = konklav_store::events::pruned_through(&mut conn)
            .await
            .unwrap();
        assert!(watermark.get() > 1);
    }
    let url = format!("http://{}/v1/events", running.relying);
    let mut feed = SseReader::open(&url, &service, Some("1")).await;
    let event = feed.next().await;
    assert_eq!(event.event, "reset");

    // A cursor from the future resets too.
    let mut feed = SseReader::open(&url, &service, Some("999999")).await;
    assert_eq!(feed.next().await.event, "reset");
}

// r[verify feed.batch]
// r[verify feed.at-least-once]
#[tokio::test(flavor = "multi_thread")]
async fn serves_pages_of_events() {
    let app = TestApp::new().await;
    let service = app.service_token().await;
    app.human("ada@example.com", PASSWORD).await;
    for _ in 0..3 {
        login(&app, "ada@example.com").await;
    }
    let first = app
        .with_bearer(
            Method::GET,
            "/v1/events/batch?after=0&limit=2&kinds=session.changed",
            &service,
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    assert_eq!(first.body["reset"], false);
    let next = first.body["next"].as_i64().unwrap();
    let rest = app
        .with_bearer(
            Method::GET,
            &format!("/v1/events/batch?after={next}&kinds=session.changed"),
            &service,
        )
        .await;
    let total = first.body["events"].as_array().unwrap().len()
        + rest.body["events"].as_array().unwrap().len();
    assert_eq!(
        total, 4,
        "one session for the service principal, three for ada"
    );
    // Re-reading from the same cursor yields the same events again.
    let again = app
        .with_bearer(
            Method::GET,
            &format!("/v1/events/batch?after={next}&kinds=session.changed"),
            &service,
        )
        .await;
    assert_eq!(again.body["events"], rest.body["events"]);
}

// r[verify feed.authorization]
#[tokio::test(flavor = "multi_thread")]
async fn only_service_principals_read_the_feed() {
    let app = TestApp::new().await;
    app.human("ada@example.com", PASSWORD).await;
    let human = login(&app, "ada@example.com").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = app
        .with_bearer(Method::GET, "/v1/events/batch", &human)
        .await;
    assert_eq!(reply.code(), "FORBIDDEN");
}

// r[verify feed.self-contained-session]
#[tokio::test(flavor = "multi_thread")]
async fn session_states_match_session_changed_payloads() {
    let app = TestApp::new().await;
    let service = app.service_token().await;
    app.human("ada@example.com", PASSWORD).await;
    let session = login(&app, "ada@example.com").await;
    let id = session["session_id"].as_str().unwrap();
    let state = app
        .with_bearer(Method::GET, &format!("/v1/session-states/{id}"), &service)
        .await;
    assert_eq!(state.body["session"], id);
    assert_eq!(state.body["version"], 1);
    assert_eq!(state.body["revoked"], false);
    assert!(state.body["expires_at"].is_i64());
}

// r[verify platform.server.limits]
#[tokio::test(flavor = "multi_thread")]
async fn change_feed_streams_are_capped() {
    use konklav_server::feed::FeedHub;
    use konklav_server::surface::{self, Surface};
    use tower::ServiceExt;

    let app = TestApp::new().await;
    let token = app.service_token().await;
    let state = konklav_server::AppState {
        feed: std::sync::Arc::new(FeedHub::new(Duration::from_millis(100)).with_max_streams(1)),
        ..app.state.clone()
    };
    let router = surface::router(&Surface::ALL, state);
    let open = || {
        let request = axum::http::Request::get("/v1/events")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        router.clone().oneshot(request)
    };
    let first = open().await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let second = open().await.unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(first);
    let third = open().await.unwrap();
    assert_eq!(
        third.status(),
        StatusCode::OK,
        "closing a stream frees its slot"
    );
}

// r[verify feed.subject-erased]
// r[verify subject.erasure.list]
#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_streams_live_and_is_still_listed_after_a_reset() {
    let app = TestApp::new().await;
    let running = app.serve().await;
    let service = app.service_token().await;
    let ada = app.human("ada@example.com", PASSWORD).await;
    login(&app, "ada@example.com").await;

    let url = format!("http://{}/v1/events", running.relying);
    let mut feed = SseReader::open(&url, &service, Some("0")).await;
    let erased = app
        .control(Method::POST, &format!("/v1/subjects/{ada}/erase"), None)
        .await;
    assert_eq!(erased.status, StatusCode::OK, "{:?}", erased.body);

    // The erasure comes last, after what it caused.
    let mut seen = Vec::new();
    let event = loop {
        let event = feed.next().await;
        if event.event == "subject.erased" {
            break event;
        }
        if event.data["payload"].to_string().contains(&ada) {
            seen.push(event.event);
        }
    };
    assert_eq!(event.id, Some(erased.body["cursor"].to_string()));
    assert_eq!(event.data["payload"]["subject"], ada);
    assert!(
        seen.iter().any(|kind| kind == "session.changed"),
        "{seen:?}"
    );

    // A consumer that was away for longer than retention is told to reset,
    // and reads what it missed from the list, which is never pruned.
    {
        let mut conn = app.db.pool().get().await.unwrap();
        konklav_store::events::prune_before(
            &mut conn,
            chrono::Utc::now() + chrono::Duration::seconds(1),
            1000,
        )
        .await
        .unwrap();
    }
    let mut feed = SseReader::open(&url, &service, Some("1")).await;
    assert_eq!(feed.next().await.event, "reset");
    let listed = app
        .with_bearer(Method::GET, "/v1/erased-subjects?since=0", &service)
        .await;
    assert_eq!(
        listed.body,
        json!({"subjects": [event.data["payload"]], "next": null})
    );
}

// r[verify feed.kinds]
#[tokio::test(flavor = "multi_thread")]
async fn disabling_and_enabling_a_subject_emits_subject_changed() {
    let app = TestApp::new().await;
    let ada = app.human("ada@example.com", PASSWORD).await;
    let consumer = app.service_token().await;

    for action in ["disable", "enable"] {
        let reply = app
            .control(Method::POST, &format!("/v1/subjects/{ada}/{action}"), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    }

    let feed = app
        .with_bearer(
            Method::GET,
            "/v1/events/batch?after=0&kinds=subject.changed",
            &consumer,
        )
        .await;
    assert_eq!(feed.status, StatusCode::OK, "{:?}", feed.body);
    let states: Vec<_> = feed.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["payload"]["subject"] == ada.as_str())
        .map(|event| event["payload"]["state"].clone())
        .collect();
    assert_eq!(
        states,
        [json!("disabled"), json!("active")],
        "{:?}",
        feed.body
    );
}
