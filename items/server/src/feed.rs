//! The change feed: Server-Sent Events and a paged JSON variant over the
//! outbox, woken by Postgres notifications.

use std::collections::{BTreeSet, VecDeque};
use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use konklav_api::{EventPage, EventQuery};
use konklav_core::feed::{FeedEvent, POSITION, RESET, SessionChanged};
use konklav_core::{Cursor, SessionId};
use konklav_store::metadata::Object;
use konklav_store::{Pool, events, sessions};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::error::{ApiError, ErrorCode};
use crate::relying_api::require_service;
use crate::{AppState, capabilities};

/// The interval between heartbeat comments on idle streams.
// r[impl feed.sse.heartbeat]
pub const HEARTBEAT: Duration = Duration::from_secs(10);
const PAGE: i64 = 200;

/// The change feed's routes, with the `OpenAPI` description of each taken
/// from its handler's `#[utoipa::path]`.
pub(crate) fn routes() -> utoipa_axum::router::OpenApiRouter<AppState> {
    utoipa_axum::router::OpenApiRouter::new()
        .routes(utoipa_axum::routes!(stream_events))
        .routes(utoipa_axum::routes!(batch_events))
        .routes(utoipa_axum::routes!(session_state))
}

/// Wakes streams when events are appended, and bounds how many are open.
pub struct FeedHub {
    notify: Notify,
    poll_interval: Duration,
    streams: std::sync::Arc<Semaphore>,
}

impl FeedHub {
    /// Streams open at once by default.
    pub const DEFAULT_MAX_STREAMS: usize = 1000;

    #[must_use]
    pub fn new(poll_interval: Duration) -> Self {
        Self {
            notify: Notify::new(),
            poll_interval,
            streams: std::sync::Arc::new(Semaphore::new(Self::DEFAULT_MAX_STREAMS)),
        }
    }

    /// Allows at most `max` streams open at once.
    #[must_use]
    pub fn with_max_streams(mut self, max: usize) -> Self {
        self.streams = std::sync::Arc::new(Semaphore::new(max));
        self
    }

    pub fn wake(&self) {
        self.notify.notify_waiters();
    }
}

/// Listens for `konklav_event` notifications and wakes streams, reconnecting
/// with backoff. Streams poll anyway, so this only reduces latency.
// r[impl feed.notify-hint-only]
pub async fn listen(url: String, hub: std::sync::Arc<FeedHub>) {
    use futures_util::StreamExt;
    let mut backoff = Duration::from_millis(500);
    loop {
        match tokio_postgres::connect(&url, tokio_postgres::NoTls).await {
            Ok((client, mut connection)) => {
                let hub = hub.clone();
                let messages = tokio::spawn(async move {
                    let mut stream =
                        futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
                    while let Some(message) = stream.next().await {
                        match message {
                            Ok(tokio_postgres::AsyncMessage::Notification(_)) => hub.wake(),
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                });
                if client.batch_execute("listen konklav_event").await.is_ok() {
                    backoff = Duration::from_millis(500);
                    let _ = messages.await;
                }
                drop(client);
                tracing::warn!("change-feed listener disconnected; retrying");
            }
            Err(error) => tracing::warn!(%error, "change-feed listener cannot connect"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

fn kinds(query: &EventQuery) -> Option<BTreeSet<String>> {
    query.kinds.as_ref().map(|kinds| {
        kinds
            .split(',')
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty())
            .collect()
    })
}

/// Where a consumer starts: its cursor, or a reset to the watermark when the
/// cursor can't be resumed (pruned, or ahead of the outbox).
async fn resume_point(
    conn: &mut konklav_store::Connection,
    requested: Option<Cursor>,
) -> Result<(Cursor, bool), ApiError> {
    let head = events::head(conn).await?;
    let Some(requested) = requested else {
        return Ok((head, false));
    };
    let watermark = events::pruned_through(conn).await?;
    if requested < watermark || requested > head {
        // r[impl feed.reset]
        Ok((watermark, true))
    } else {
        Ok((requested, false))
    }
}

const DELIVERY: &str = "delivery.requested";
const METADATA_CHANGED: &str = "metadata.changed";
const INVITE_REDEEMED: &str = "invite.redeemed";

/// What a consumer may see beyond the events themselves.
#[derive(Clone, Debug, Default)]
struct Access {
    /// Holds the delivery capability.
    delivery: bool,
    /// The kinds of object whose metadata it could read on the control
    /// plane.
    metadata: std::collections::HashSet<Object>,
}

impl Access {
    async fn of(
        conn: &mut konklav_store::Connection,
        caller: konklav_core::SubjectId,
    ) -> Result<Self, ApiError> {
        let held = capabilities::held(conn, caller).await?;
        let all = held.contains(capabilities::CONTROL_ALL);
        Ok(Self {
            delivery: held.contains(capabilities::DELIVERY_READ),
            metadata: Object::ALL
                .into_iter()
                .filter(|object| all || held.contains(crate::metadata::capability(*object)))
                .collect(),
        })
    }
}

/// Whether a consumer sees `event`: it matches the kinds filter, and delivery
/// requests only go to holders of the delivery capability.
fn visible(event: &events::Event, kinds: Option<&BTreeSet<String>>, access: &Access) -> bool {
    kinds.is_none_or(|kinds| kinds.contains(&event.kind))
        && (event.kind != DELIVERY || access.delivery)
}

/// Converts an outbox row for a consumer: removes challenge material and
/// the invite's metadata from delivery requests whose challenge has
/// expired, so replays reveal nothing usable, and withholds metadata the
/// consumer couldn't read on the control plane.
// r[impl challenge.delivery.no-replay]
// r[impl metadata.feed]
fn to_feed_event(event: events::Event, access: &Access) -> FeedEvent {
    let mut payload = event.payload;
    if event.kind == DELIVERY {
        let expired = payload["expires_at"]
            .as_i64()
            .is_none_or(|at| at <= chrono::Utc::now().timestamp());
        if expired && let Some(object) = payload.as_object_mut() {
            object.remove("material");
            object.remove("metadata");
        }
    }
    let about = match event.kind.as_str() {
        METADATA_CHANGED => payload["object"].as_str().and_then(Object::parse),
        INVITE_REDEEMED => Some(Object::Invite),
        _ => None,
    };
    if let Some(object) = about
        && !access.metadata.contains(&object)
        && let Some(fields) = payload.as_object_mut()
    {
        fields.remove("metadata");
    }
    FeedEvent {
        cursor: Cursor::new(event.cursor),
        kind: event.kind,
        payload,
    }
}

fn sse(event: &FeedEvent) -> Event {
    Event::default()
        .id(event.cursor.to_string())
        .event(event.kind.clone())
        .data(serde_json::to_string(event).unwrap_or_default())
}

/// The payload of the `position` or `reset` event that tells a consumer it
/// has everything up to the head.
fn caught_up_payload() -> serde_json::Value {
    serde_json::json!({"caught_up": true})
}

struct StreamState {
    pool: Pool,
    hub: std::sync::Arc<FeedHub>,
    cursor: Cursor,
    kinds: Option<BTreeSet<String>>,
    /// What the consumer may see.
    access: Access,
    buffer: VecDeque<FeedEvent>,
    /// The consumer has been told that it has everything up to the head.
    caught_up: bool,
    /// Held until the stream ends.
    _slot: StreamSlot,
}

/// A stream's place among the open ones, counted while it's held.
struct StreamSlot(#[allow(dead_code)] OwnedSemaphorePermit);

impl StreamSlot {
    fn new(permit: OwnedSemaphorePermit) -> Self {
        crate::telemetry::metrics::METRICS.feed_streams.add(1, &[]);
        Self(permit)
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        crate::telemetry::metrics::METRICS.feed_streams.add(-1, &[]);
    }
}

/// Streams the change feed.
///
/// Server-Sent Events: each event's `id` is its cursor, its `event` its
/// kind and its `data` a `FeedEvent` as JSON. The stream starts with a
/// `position` or a `reset` event, sends `caught_up` once it has served what
/// was there, and a `:heartbeat` comment every 10 seconds while idle.
/// Reconnect with `Last-Event-ID` to resume.
// r[impl feed.sse]
// r[impl feed.sse.kinds-filter]
// r[impl feed.at-least-once]
#[utoipa::path(get, path = "/events", operation_id = "stream_events", tag = "feed",
    params(EventQuery, ("Last-Event-ID" = Option<i64>, Header, description = "Resume after this cursor")),
    responses((status = 200, description = "A stream of Server-Sent Events", content_type = "text/event-stream", body = String)))]
async fn stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let mut conn = state.pool.get().await?;
    // r[impl feed.authorization]
    let caller = require_service(&state, &mut conn, &headers).await?;
    // Streams outlive the request timeout, so they are bounded here.
    // r[impl platform.server.limits]
    let slot = state
        .feed
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::Overloaded, "too many change-feed streams"))?;
    let access = Access::of(&mut conn, caller).await?;
    let requested = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok())
        .or(query.after)
        .map(Cursor::new);
    let (cursor, reset) = resume_point(&mut conn, requested).await?;
    // With nothing after the cursor, the stream has nothing to replay.
    let caught_up = events::head(&mut conn).await? <= cursor;
    drop(conn);

    // Every stream starts by saying where it starts, so a consumer that
    // connected without a cursor knows its place on a quiet feed.
    // r[impl feed.sse.position]
    let buffer = VecDeque::from([FeedEvent {
        cursor,
        kind: if reset { RESET } else { POSITION }.into(),
        payload: if caught_up {
            caught_up_payload()
        } else {
            serde_json::json!({})
        },
    }]);
    let initial = StreamState {
        pool: state.pool.clone(),
        hub: state.feed.clone(),
        cursor,
        kinds: kinds(&query),
        access,
        buffer,
        caught_up,
        _slot: StreamSlot::new(slot),
    };
    let stream = futures_util::stream::unfold(initial, |mut state| async move {
        loop {
            if let Some(event) = state.buffer.pop_front() {
                return Some((Ok(sse(&event)), state));
            }
            // Register for wake-ups before reading, so nothing slips between.
            let hub = state.hub.clone();
            let notified = hub.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut conn = state.pool.get().await.ok()?;
            let page = events::after(&mut conn, state.cursor, PAGE).await.ok()?;
            drop(conn);
            if page.is_empty() {
                // The backlog is replayed: say so once, at the cursor
                // reached, which may be past the last event the consumer
                // could see.
                // r[impl feed.sse.caught-up]
                if !state.caught_up {
                    state.caught_up = true;
                    let event = FeedEvent {
                        cursor: state.cursor,
                        kind: POSITION.into(),
                        payload: caught_up_payload(),
                    };
                    return Some((Ok(sse(&event)), state));
                }
                tokio::select! {
                    () = &mut notified => {}
                    () = tokio::time::sleep(hub.poll_interval) => {}
                }
                continue;
            }
            for event in page {
                state.cursor = Cursor::new(event.cursor);
                if visible(&event, state.kinds.as_ref(), &state.access) {
                    state.buffer.push_back(to_feed_event(event, &state.access));
                }
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(HEARTBEAT).text("heartbeat")))
}

/// Reads a page of the change feed.
///
/// The feed as paged JSON, for consumers that poll.
// r[impl feed.batch]
#[utoipa::path(get, path = "/events/batch", operation_id = "batch_events", tag = "feed",
    params(EventQuery),
    responses((status = 200, body = EventPage)))]
async fn batch_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventQuery>,
) -> Result<Json<EventPage>, ApiError> {
    let mut conn = state.pool.get().await?;
    let caller = require_service(&state, &mut conn, &headers).await?;
    let access = Access::of(&mut conn, caller).await?;
    let requested = Cursor::new(query.after.unwrap_or(0));
    let (cursor, reset) = resume_point(&mut conn, Some(requested)).await?;
    let limit = query.limit.unwrap_or(PAGE).clamp(1, 1000);
    let page = events::after(&mut conn, cursor, limit).await?;
    let next = page.last().map_or(cursor, |e| Cursor::new(e.cursor));
    let kinds = kinds(&query);
    Ok(Json(EventPage {
        events: page
            .into_iter()
            .filter(|e| visible(e, kinds.as_ref(), &access))
            .map(|e| to_feed_event(e, &access))
            .collect(),
        next,
        reset,
    }))
}

/// A session's state.
///
/// In the same shape as a `session.changed` payload, for caches that
/// haven't seen one yet.
#[utoipa::path(get, path = "/session-states/{id}", operation_id = "session_state", tag = "feed",
    params(("id" = SessionId, Path)),
    responses((status = 200, body = SessionChanged)))]
async fn session_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SessionChanged>, ApiError> {
    let id: SessionId = id
        .parse()
        .map_err(|_| ApiError::invalid_request("session id is not a valid identifier"))?;
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    let session = sessions::get(&mut conn, id)
        .await
        .map_err(|_| ApiError::not_found("session"))?;
    Ok(Json(SessionChanged {
        session: session.id,
        subject: session.subject_id,
        version: session.version,
        revoked: session.revoked_at.is_some(),
        expires_at: session.expires_at.timestamp(),
    }))
}
