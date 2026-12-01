//! The native Rust host binding for the relying core.
//!
//! [`RelyingClient`] owns a [`Relying`] core and does its I/O on tokio:
//!
//! - It logs in as a service principal with a secret key and keeps a token.
//! - It keeps the change feed (SSE) connected, resuming by cursor.
//! - It runs the core's background work: refreshing JWKS and entitlement
//!   sets before they are needed.
//! - It answers [`RelyingClient::decide`] from the core, fetching whatever
//!   the core still needs, or asking `/v1/check` when the core says the
//!   caches can't be trusted.
//! - It accepts a request's presentation once
//!   ([`RelyingClient::accept_request`]), for a host that needs the verified
//!   claims before it can state the requirements, or decides more than once
//!   per request, and decides for it later, as often as the request needs
//!   ([`RelyingClient::decide_accepted`]), without checking its DPoP proof
//!   again, until it releases it ([`RelyingClient::release_accepted`]).
//! - It hands erasures to the relying system: [`RelyingClient::erasures`]
//!   yields each erased subject as the feed reports it, and says when some
//!   may have been missed; [`RelyingClient::erased_subjects`] reads the
//!   erased subjects from Konklav to catch up.
//! - It lists who holds a role in a tenant ([`RelyingClient::role_holders`]),
//!   for a relying system that has to reach everyone holding it.
//!
//! [`rate_limit::RateLimit`] enforces rate limits, through Redis with the
//! `redis` feature and in memory always. [`pacing`] and [`fake_ids`] keep a
//! relying system's own endpoints from showing, through their timing or
//! their ids, whether a record exists.
//!
//! The decision rules live in `konklav-relying`; this crate only moves bytes.

pub mod fake_ids;
pub mod pacing;
pub mod rate_limit;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use konklav_authz::{Decision, DenyReason, EntitlementSet, Requirements, RouteAuthority};
pub use konklav_core::feed::SubjectErased;
use konklav_core::feed::{FeedEvent, SessionChanged};
use konklav_core::{Cursor, SubjectId, TenantId};
use konklav_relying::{
    Acceptance, Config, Key, Need, Outcome, PresentationId, Relying, ScopeRecord, Verification,
};
pub use konklav_relying::{ErasureNotice, Presented, RequestDescriptor, policy};
use konklav_token::{AccessClaims, JwkSet, TokenKind};
use serde::Deserialize;
use tokio::sync::{Notify, mpsc};

/// How long connecting to Konklav may take, and any request but the feed.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Where Konklav is and how to authenticate to it.
///
/// ```
/// use konklav_relying::Config;
/// use konklav_relying_client::{ClientConfig, RelyingClient};
///
/// # async fn run() {
/// let client = RelyingClient::new(ClientConfig {
///     relying_url: "https://konklav.internal:8081".into(),
///     subject_url: "https://id.example".into(),
///     key_id: "0193a2f1-7c1e-7000-8000-000000000000".into(),
///     secret: std::env::var("KONKLAV_SECRET").unwrap_or_default(),
///     core: Config {
///         issuer: "https://id.example".into(),
///         audiences: vec!["docs-api".into()],
///         ..Config::default()
///     },
/// });
/// // Inside a tokio runtime; the tasks run until their handles are aborted.
/// let _tasks = client.start();
/// # }
/// ```
#[derive(Clone)]
pub struct ClientConfig {
    /// Base URL of the relying surface, such as `https://konklav:8081`.
    pub relying_url: String,
    /// Base URL of the subject-facing surface, for the service login.
    pub subject_url: String,
    /// The service principal's secret-key credential id and secret.
    pub key_id: String,
    pub secret: String,
    pub core: Config,
}

// The secret stays out of logs.
// r[impl item.relying-client.http]
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("relying_url", &self.relying_url)
            .field("subject_url", &self.subject_url)
            .field("key_id", &self.key_id)
            .field("secret", &"[redacted]")
            .field("core", &self.core)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("konklav answered {status}: {body}")]
    Status { status: u16, body: String },
    #[error("could not reach a decision")]
    Exhausted,
    /// The caches can't be trusted yet, as before the change feed connects,
    /// and a decision without a token has no check API to fall back to.
    #[error("the relying caches can't be trusted yet")]
    Untrusted,
}

/// What verifying a request's presentation found.
#[derive(Clone, Debug, PartialEq)]
pub enum Verified<T> {
    /// The token verifies, its session is current and any proof is
    /// accepted.
    Valid(T),
    /// The token doesn't verify, or its session has ended or moved on.
    Invalid,
    /// Refused for the DPoP proof or the authorization scheme: answer with
    /// `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.
    InvalidProof,
}

/// A request's presentation that [`RelyingClient::accept_request`]
/// accepted, for the decisions of its request with
/// [`RelyingClient::decide_accepted`], until it expires or
/// [`RelyingClient::release_accepted`] releases it.
#[derive(Clone, Debug, PartialEq)]
pub struct AcceptedRequest {
    claims: AccessClaims,
    presentation: PresentationId,
    access_token: String,
}

impl AcceptedRequest {
    /// The verified token's claims.
    #[must_use]
    pub fn claims(&self) -> &AccessClaims {
        &self.claims
    }
}

/// A presentation the core holds while the check API verifies its token:
/// released when dropped, so a token the check API refuses, an error or a
/// cancelled request leaves nothing held, unless it is kept.
struct Held<'a> {
    client: &'a RelyingClient,
    presentation: Option<PresentationId>,
}

impl Held<'_> {
    /// The check API vouched for the token: the presentation stays held.
    fn keep(mut self) -> PresentationId {
        self.presentation
            .take()
            .expect("a presentation is held until it is kept")
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if let Some(presentation) = self.presentation.take() {
            self.client.core().release_accepted(presentation);
        }
    }
}

/// A fetch under way. Dropped before it landed, it is reported to the core
/// as failed.
struct Unreported<'a> {
    client: &'a RelyingClient,
    need: Option<&'a Need>,
}

impl Drop for Unreported<'_> {
    fn drop(&mut self) {
        if let Some(need) = self.need {
            self.client.core().on_fetch_failed(need);
        }
    }
}

/// The shortest wait after background work in which a fetch failed.
const FETCH_BACKOFF_MIN: Duration = Duration::from_millis(250);
/// The longest.
const FETCH_BACKOFF_MAX: Duration = Duration::from_secs(10);

/// How long background work waits after a fetch failed: twice as long for
/// each round that failed in a row, up to the longest wait.
#[derive(Default)]
struct FetchBackoff {
    failures: u32,
}

impl FetchBackoff {
    /// The next wait, drawn from its upper half so that hosts that lost
    /// Konklav together don't all come back at once.
    fn next(&mut self) -> Duration {
        let doubled = FETCH_BACKOFF_MIN.saturating_mul(1 << self.failures.min(16));
        let full = doubled.min(FETCH_BACKOFF_MAX);
        self.failures = self.failures.saturating_add(1);
        let half = full / 2;
        let spread = u64::try_from(half.as_micros()).unwrap_or(u64::MAX);
        half + Duration::from_micros(pacing::below(spread.saturating_add(1)))
    }
}

/// Every token kind, for verifying a token through the check API whatever
/// its kind.
const EVERY_TOKEN_KIND: [TokenKind; 5] = [
    TokenKind::Partial,
    TokenKind::Identity,
    TokenKind::Tenant,
    TokenKind::ResetPassword,
    TokenKind::Invite,
];

/// `value` as one percent-encoded URL path segment: scope ids are opaque.
/// `None` for what no path segment can carry: nothing, and `.` and `..`,
/// which a URL takes for dot segments however they are encoded, so the
/// request would go to another path.
// r[impl item.relying-client.path-segments]
fn path_segment(value: &str) -> Option<String> {
    if matches!(value, "" | "." | "..") {
        return None;
    }
    Some(
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC)
            .to_string(),
    )
}

/// Where Konklav answers for the registered scope `kind`/`id`, if a path
/// can name it.
fn registered_scope_path(kind: &str, id: &str) -> Option<String> {
    Some(format!(
        "/v1/registered-scopes/{}/{}",
        path_segment(kind)?,
        path_segment(id)?
    ))
}

/// Where Konklav lists the holders of `role` in `tenant`, if a path can
/// name them.
fn role_holders_path(tenant: &str, role: &str) -> Option<String> {
    Some(format!(
        "/v1/role-holders/{}/{}",
        path_segment(tenant)?,
        path_segment(role)?
    ))
}

/// The current time in Unix milliseconds.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

struct ServiceToken {
    token: String,
    refresh_at: u64,
}

struct Inner {
    config: ClientConfig,
    core: Mutex<Relying>,
    http: reqwest::Client,
    token: tokio::sync::Mutex<Option<ServiceToken>>,
    wake: Notify,
    /// Where erasure notices go, once the host has asked for them.
    erasures: Mutex<Option<mpsc::UnboundedSender<ErasureNotice>>>,
}

/// A relying client. Cheap to clone; clones share caches.
#[derive(Clone)]
pub struct RelyingClient {
    inner: Arc<Inner>,
}

/// One page of `/v1/role-holders/{tenant}/{role}`.
#[derive(Deserialize)]
struct HolderPage {
    subjects: Vec<SubjectId>,
    next: Option<SubjectId>,
}

/// One page of `/v1/erased-subjects`.
#[derive(Deserialize)]
struct ErasedPage {
    subjects: Vec<SubjectErased>,
    next: Option<konklav_core::SubjectId>,
}

#[derive(Deserialize)]
struct LoginResponse {
    access_token: String,
    expires_in: u64,
}

/// The HTTP client: it gives up on a Konklav that doesn't answer, and never
/// follows a redirect, which would send the secret key or a token wherever
/// the redirect points.
// r[impl item.relying-client.http]
fn http_client(core: &Config) -> reqwest::Client {
    // The feed's stream stays open, so only its silence is bounded: by when
    // the core stops trusting it anyway (`relying.fallback.lag`).
    let silence = core.heartbeat_ms.saturating_mul(core.missed_heartbeats);
    reqwest::Client::builder()
        .connect_timeout(REQUEST_TIMEOUT)
        .read_timeout(Duration::from_millis(silence.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("the HTTP client can be built")
}

impl RelyingClient {
    /// # Panics
    ///
    /// If the HTTP client can't be built, as `reqwest::Client::new` does.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        let core = Relying::new(config.core.clone());
        let http = http_client(&config.core);
        Self {
            inner: Arc::new(Inner {
                config,
                core: Mutex::new(core),
                http,
                token: tokio::sync::Mutex::new(None),
                wake: Notify::new(),
                erasures: Mutex::new(None),
            }),
        }
    }

    /// Starts the feed and background work. They run until the returned
    /// handles are aborted.
    #[must_use]
    pub fn start(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let feed = self.clone();
        let work = self.clone();
        vec![
            tokio::spawn(async move { feed.run_feed().await }),
            tokio::spawn(async move { work.run_work().await }),
        ]
    }

    /// The erasure notices from now on: each subject Konklav erases, so the
    /// relying system can remove its own data about it, and
    /// [`ErasureNotice::Missed`] when erasures may have been missed and
    /// [`Self::erased_subjects`] should be read.
    ///
    /// Call this before [`Self::start`]: a client that starts following
    /// the feed says at once that it may have missed erasures while it
    /// wasn't running. The same erasure may arrive more than once. Notices
    /// wait in the receiver without bound and are lost with it, so a
    /// relying system that must not miss one keeps the time it has handled
    /// erasures up to in its own storage, and reads
    /// [`Self::erased_subjects`] from there when it starts and on
    /// [`ErasureNotice::Missed`]. Only the latest receiver gets notices.
    // r[impl relying.erasure.notify]
    // r[impl relying.erasure.reset]
    #[must_use]
    pub fn erasures(&self) -> mpsc::UnboundedReceiver<ErasureNotice> {
        let (sender, receiver) = mpsc::unbounded_channel();
        *self
            .inner
            .erasures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
        receiver
    }

    fn hand_over(&self, notice: ErasureNotice) {
        let mut erasures = self
            .inner
            .erasures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sender) = erasures.as_ref()
            && sender.send(notice).is_err()
        {
            // The host dropped its receiver.
            *erasures = None;
        }
    }

    /// Every subject Konklav erased at or after `since` (Unix seconds), or
    /// ever when `None`, in the order they were erased. Unlike the feed,
    /// this reaches back however long the relying system was away.
    pub async fn erased_subjects(&self, since: Option<i64>) -> Result<Vec<SubjectErased>, Error> {
        let mut erased = Vec::new();
        let mut after: Option<konklav_core::SubjectId> = None;
        loop {
            let path = format!(
                "/v1/erased-subjects?limit=1000{}{}",
                since
                    .map(|since| format!("&since={since}"))
                    .unwrap_or_default(),
                after
                    .map(|after| format!("&after={after}"))
                    .unwrap_or_default()
            );
            let page: ErasedPage = checked(self.get(&path).await?).await?.json().await?;
            erased.extend(page.subjects);
            match page.next {
                Some(next) => after = Some(next),
                None => return Ok(erased),
            }
        }
    }

    /// The subjects that hold `role` in `tenant` now (a tenant id, a tenant
    /// key, or `root` for a global role), ordered by subject id: active
    /// subjects whose active membership of the active tenant has an
    /// assignment of the role that isn't at a scope, or a global assignment
    /// of a global role. Disabled and erased subjects are left out.
    ///
    /// The service principal needs `konklav:tenant:holders` in the tenant,
    /// through its membership there, or globally; Konklav answers 403
    /// otherwise, and for a tenant that doesn't exist, and 404 for a role
    /// the tenant doesn't have, as this does for a tenant or role no path
    /// can name. Reads every page.
    pub async fn role_holders(&self, tenant: &str, role: &str) -> Result<Vec<SubjectId>, Error> {
        let Some(base) = role_holders_path(tenant, role) else {
            return Err(Error::Status {
                status: 404,
                body: "no path can name this tenant and role".to_owned(),
            });
        };
        let mut holders = Vec::new();
        let mut after: Option<SubjectId> = None;
        loop {
            let path = format!(
                "{base}?limit=1000{}",
                after
                    .map(|after| format!("&after={after}"))
                    .unwrap_or_default()
            );
            let page: HolderPage = checked(self.get(&path).await?).await?.json().await?;
            holders.extend(page.subjects);
            match page.next {
                Some(next) => after = Some(next),
                None => return Ok(holders),
            }
        }
    }

    fn core(&self) -> std::sync::MutexGuard<'_, Relying> {
        self.inner
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A bearer token for the relying surface, logging in when needed.
    async fn bearer(&self) -> Result<String, Error> {
        let mut token = self.inner.token.lock().await;
        if let Some(current) = token.as_ref()
            && current.refresh_at > now()
        {
            return Ok(current.token.clone());
        }
        let response = self
            .inner
            .http
            .post(format!(
                "{}/v1/login/secret-key",
                self.inner.config.subject_url
            ))
            .json(&serde_json::json!({
                "key_id": self.inner.config.key_id,
                "secret": self.inner.config.secret,
            }))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await?;
        let login: LoginResponse = checked(response).await?.json().await?;
        let lifetime = login.expires_in.saturating_mul(1000);
        *token = Some(ServiceToken {
            token: login.access_token.clone(),
            // Renew at 80% of the lifetime.
            refresh_at: now() + lifetime / 5 * 4,
        });
        Ok(login.access_token)
    }

    async fn get(&self, path: &str) -> Result<reqwest::Response, Error> {
        let url = format!("{}{path}", self.inner.config.relying_url);
        let response = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.bearer().await?)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await?;
        Ok(response)
    }

    /// Decides `requirements` for a bearer access token presented to the
    /// relying system. Fails closed: an error means deny. A
    /// sender-constrained token is denied: use
    /// [`RelyingClient::decide_request`].
    pub async fn decide(
        &self,
        token: &str,
        requirements: &Requirements,
    ) -> Result<Decision, Error> {
        self.decide_request(&Presented::bearer(token), requirements)
            .await
    }

    /// Decides `requirements` for a request's raw `Authorization` and
    /// `DPoP` headers and the public URL the client addressed, so
    /// sender-constrained tokens work too. Fails closed: an error means
    /// deny.
    // r[impl relying.decision.fail-closed]
    pub async fn decide_request(
        &self,
        presented: &Presented,
        requirements: &Requirements,
    ) -> Result<Decision, Error> {
        // The core checks any DPoP proof; the check API takes the token
        // alone.
        let token = presented.access_token().unwrap_or_default();
        for _ in 0..4 {
            let outcome = self.core().decide_presented(presented, requirements, now());
            let needs = match outcome {
                Outcome::Decided { decision } => return Ok(decision),
                Outcome::Need { needs } => needs,
            };
            if needs.contains(&Need::Check) {
                let decision = self.check(token, requirements, None).await?;
                // The proof is used once the check API vouches for the token.
                return match self.core().on_check_presented(presented, decision, now()) {
                    Outcome::Decided { decision } => Ok(decision),
                    Outcome::Need { .. } => Err(Error::Exhausted),
                };
            }
            self.fetch_all(&needs).await?;
        }
        Err(Error::Exhausted)
    }

    /// Decides `requirements` for `subject` in `tenant` without a token,
    /// from the entitlement set the client fetches and caches for them, as
    /// it does for tokens. Fails closed: an error means deny.
    ///
    /// Anything only a token carries is unmet. It is decided as for a
    /// `tenant` token whose session carries no flags and no authentication:
    /// a required session flag is denied as missing, and a required step-up
    /// as [`DenyReason::NoToken`]. It only answers whether the subject may;
    /// it doesn't act on their behalf.
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] while the caches can't be trusted, as before the
    /// change feed connects: the check API decides for tokens only, so
    /// there is nothing to fall back to. A failed fetch of the entitlement
    /// set or a registered scope is its error.
    // r[impl relying.decision.subject]
    // r[impl relying.decision.subject.fail-closed]
    pub async fn decide_for_subject(
        &self,
        subject: SubjectId,
        tenant: TenantId,
        requirements: &Requirements,
    ) -> Result<Decision, Error> {
        for _ in 0..4 {
            let outcome = self
                .core()
                .decide_for_subject(subject, tenant, requirements, now());
            match outcome {
                Outcome::Decided { decision } => return Ok(decision),
                Outcome::Need { needs } if needs.contains(&Need::Check) => {
                    return Err(Error::Untrusted);
                }
                Outcome::Need { needs } => self.fetch_all(&needs).await?,
            }
        }
        Err(Error::Exhausted)
    }

    /// Accepts a request's presentation: verifies the token, its session
    /// and any DPoP proof, once, and returns the verified claims with the
    /// presentation to decide for with [`RelyingClient::decide_accepted`],
    /// which doesn't check the proof again. Fails closed: an error means
    /// deny. Only an accepted request leaves a presentation held.
    // r[impl relying.verify.accepted-presentation]
    pub async fn accept_request(
        &self,
        presented: &Presented,
    ) -> Result<Verified<AcceptedRequest>, Error> {
        let token = presented.access_token().unwrap_or_default();
        for _ in 0..4 {
            let acceptance = self.core().accept_presented(presented, now());
            let (claims, presentation) = match acceptance {
                Acceptance::Accepted {
                    claims,
                    presentation,
                } => (*claims, presentation),
                Acceptance::Check { presentation } => {
                    // Held until this request is answered, or dropped.
                    let held = Held {
                        client: self,
                        presentation: Some(presentation),
                    };
                    let Some(claims) = self.verify_centrally(token).await? else {
                        return Ok(Verified::Invalid);
                    };
                    if !self.core().confirm_presented(presented, now()) {
                        return Ok(Verified::InvalidProof);
                    }
                    (claims, held.keep())
                }
                Acceptance::Invalid => return Ok(Verified::Invalid),
                Acceptance::InvalidProof => return Ok(Verified::InvalidProof),
                Acceptance::Need { needs } => {
                    self.fetch_all(&needs).await?;
                    continue;
                }
            };
            return Ok(Verified::Valid(AcceptedRequest {
                claims,
                presentation,
                access_token: token.to_owned(),
            }));
        }
        Err(Error::Exhausted)
    }

    /// Decides `requirements` for a request [`RelyingClient::accept_request`]
    /// accepted, as often as the request needs. Its token and session are
    /// checked each time; its proof isn't. A request released, or accepted
    /// too long ago, is denied as `invalid_token`. Fails closed: an error
    /// means deny.
    ///
    /// `route` marks the route decision: an allow's vouches are kept as the
    /// request's route authority, and every other decision is made with
    /// them, locally or through the check API alike.
    // r[impl relying.verify.route-authority]
    pub async fn decide_accepted(
        &self,
        accepted: &AcceptedRequest,
        requirements: &Requirements,
        route: bool,
    ) -> Result<Decision, Error> {
        let presentation = accepted.presentation;
        for _ in 0..4 {
            let outcome = self
                .core()
                .decide_accepted(presentation, requirements, route, now());
            let needs = match outcome {
                Outcome::Decided { decision } => return Ok(decision),
                Outcome::Need { needs } => needs,
            };
            if needs.contains(&Need::Check) {
                let authority = self.core().route_authority(presentation, route, now());
                let decision = self
                    .check(&accepted.access_token, requirements, authority.as_ref())
                    .await?;
                return match self
                    .core()
                    .on_check_accepted(presentation, route, decision, now())
                {
                    Outcome::Decided { decision } => Ok(decision),
                    Outcome::Need { .. } => Err(Error::Exhausted),
                };
            }
            self.fetch_all(&needs).await?;
        }
        Err(Error::Exhausted)
    }

    /// Releases a request [`RelyingClient::accept_request`] accepted, once
    /// it is answered: it decides nothing more, and its room in the core is
    /// free for another.
    // r[impl relying.verify.accepted-presentation]
    pub fn release_accepted(&self, accepted: &AcceptedRequest) {
        self.core().release_accepted(accepted.presentation);
    }

    /// Verifies a request's token, its session and any DPoP proof, without
    /// deciding anything: for requests that need no decision, such as to
    /// public routes. Fails closed: an error means deny.
    pub async fn verify_request(
        &self,
        presented: &Presented,
    ) -> Result<Verified<AccessClaims>, Error> {
        for _ in 0..4 {
            let verification = self.core().verify_presented(presented, now());
            match verification {
                Verification::Verified { claims } => return Ok(Verified::Valid(*claims)),
                Verification::Invalid => return Ok(Verified::Invalid),
                Verification::InvalidProof => return Ok(Verified::InvalidProof),
                Verification::Need { needs } if needs.contains(&Need::Check) => {
                    let token = presented.access_token().unwrap_or_default();
                    let Some(claims) = self.verify_centrally(token).await? else {
                        return Ok(Verified::Invalid);
                    };
                    // The proof is used once the check API vouches for the
                    // token.
                    return Ok(if self.core().confirm_presented(presented, now()) {
                        Verified::Valid(claims)
                    } else {
                        Verified::InvalidProof
                    });
                }
                Verification::Need { needs } => self.fetch_all(&needs).await?,
            }
        }
        Err(Error::Exhausted)
    }

    async fn fetch_all(&self, needs: &[Need]) -> Result<(), Error> {
        let results =
            futures_util::future::join_all(needs.iter().map(|need| self.fetch(need))).await;
        results
            .into_iter()
            .find_map(Result::err)
            .map_or(Ok(()), Err)
    }

    /// Verifies `token` through the check API, for when the caches can't
    /// be trusted: its claims if the check API vouches for it.
    async fn verify_centrally(&self, token: &str) -> Result<Option<AccessClaims>, Error> {
        let any = Requirements {
            token_kinds: Some(EVERY_TOKEN_KIND.into_iter().collect()),
            ..Requirements::default()
        };
        let decision = self.check(token, &any, None).await?;
        if matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::InvalidToken | DenyReason::InvalidDpopProof
            }
        ) {
            return Ok(None);
        }
        // The check API vouched for the token; read its claims.
        Ok(konklav_token::decode_claims_unverified(token))
    }

    /// Asks Konklav's check API, for when local caches can't be trusted,
    /// for a token with one of the audiences this relying system accepts.
    /// `route_authority` goes with a later decision of an accepted request
    /// (`authz.api.check-route-authority`).
    // r[impl relying.verify.audiences]
    async fn check(
        &self,
        token: &str,
        requirements: &Requirements,
        route_authority: Option<&RouteAuthority>,
    ) -> Result<Decision, Error> {
        let url = format!("{}/v1/check", self.inner.config.relying_url);
        let mut body = serde_json::json!({
            "token": token,
            "requirements": requirements,
            "audiences": self.inner.config.core.audiences,
        });
        if let Some(authority) = route_authority {
            body["route_authority"] = serde_json::to_value(authority).unwrap_or_default();
        }
        let response = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.bearer().await?)
            .json(&body)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await?;
        match Relying::from_check(checked(response).await?.json::<Decision>().await?) {
            Outcome::Decided { decision } => Ok(decision),
            Outcome::Need { .. } => Err(Error::Exhausted),
        }
    }

    /// Fetches one thing the core needs and hands it over. The core hears
    /// of every fetch that doesn't land: one that fails, and one given up
    /// because its request's future was dropped, as when the client goes
    /// away. The core takes it to be in flight until then.
    // r[impl item.relying-client.fetch-reported]
    async fn fetch(&self, need: &Need) -> Result<(), Error> {
        let mut unreported = Unreported {
            client: self,
            need: Some(need),
        };
        let result = self.fetch_inner(need).await;
        if result.is_ok() {
            unreported.need = None;
        }
        result
    }

    async fn fetch_inner(&self, need: &Need) -> Result<(), Error> {
        match need {
            Need::Jwks => {
                let jwks: JwkSet = checked(self.get("/.well-known/jwks.json").await?)
                    .await?
                    .json()
                    .await?;
                self.core().on_jwks(jwks, now());
            }
            Need::Session { session } => {
                let response = self.get(&format!("/v1/session-states/{session}")).await?;
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    self.core().on_session_unknown(*session);
                } else {
                    let state: SessionChanged = checked(response).await?.json().await?;
                    self.core().on_session(state);
                }
            }
            Need::Entitlements { key } => {
                let set: EntitlementSet = checked(self.get(&entitlements_path(key)).await?)
                    .await?
                    .json()
                    .await?;
                self.core().on_entitlements(set, now());
            }
            Need::RegisteredScope { kind, id } => {
                let Some(path) = registered_scope_path(kind, id) else {
                    // Konklav can't be asked for it, so it holds no such scope.
                    self.core().on_registered_scope_unknown(kind, id, now());
                    return Ok(());
                };
                let response = self.get(&path).await?;
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    self.core().on_registered_scope_unknown(kind, id, now());
                } else {
                    let record: ScopeRecord = checked(response).await?.json().await?;
                    self.core().on_registered_scope(record, now());
                }
            }
            Need::Check => {}
        }
        Ok(())
    }

    /// Waits until the client reflects every change up to `cursor` (a write
    /// response's cursor), or the timeout passes. Returns whether it caught
    /// up.
    pub async fn await_cursor(&self, cursor: Cursor, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.core().await_cursor(cursor) {
                return true;
            }
            self.inner.wake.notify_waiters();
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // r[impl relying.cache.background-backoff]
    async fn run_work(&self) {
        let mut backoff = FetchBackoff::default();
        loop {
            let work = self.core().poll_work(now());
            let mut failed = false;
            for need in &work.fetch {
                if let Err(error) = self.fetch(need).await {
                    tracing::warn!(%error, ?need, "background fetch failed");
                    failed = true;
                }
            }
            if failed {
                // The core asks for a failed fetch again at once: with
                // Konklav down that would spin.
                tokio::time::sleep(backoff.next()).await;
                continue;
            }
            backoff = FetchBackoff::default();
            if !work.fetch.is_empty() {
                continue;
            }
            let wait = Duration::from_millis(work.next_poll_at.saturating_sub(now()).max(1));
            tokio::select! {
                () = self.inner.wake.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn run_feed(&self) {
        let mut backoff = Duration::from_millis(250);
        loop {
            match self.follow_feed().await {
                Ok(()) => backoff = Duration::from_millis(250),
                Err(error) => tracing::warn!(%error, "change feed disconnected"),
            }
            self.core().on_feed_lost();
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(10));
        }
    }

    /// Follows the feed until it ends or fails.
    async fn follow_feed(&self) -> Result<(), Error> {
        let mut request = self
            .inner
            .http
            .get(format!("{}/v1/events", self.inner.config.relying_url))
            .bearer_auth(self.bearer().await?);
        if let Some(cursor) = self.core().feed_cursor() {
            request = request.header("last-event-id", cursor.to_string());
        }
        let response = checked(request.send().await?).await?;
        self.core().on_feed_connected(now());
        self.inner.wake.notify_waiters();
        let mut stream = response.bytes_stream();
        let mut buffer = String::new();
        while let Some(chunk) = stream.next().await {
            buffer.push_str(&String::from_utf8_lossy(&chunk?));
            while let Some(end) = buffer.find("\n\n") {
                let block: String = buffer.drain(..end + 2).collect();
                let data = block
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .map(str::trim)
                    .collect::<String>();
                if data.is_empty() {
                    // A heartbeat comment.
                    self.core().on_feed_activity(now());
                    continue;
                }
                let event: FeedEvent = serde_json::from_str(&data).map_err(|e| Error::Status {
                    status: 0,
                    body: format!("malformed feed event: {e}"),
                })?;
                let notice =
                    self.core()
                        .on_feed_event(&event, now())
                        .map_err(|e| Error::Status {
                            status: 0,
                            body: format!("malformed feed event: {e}"),
                        })?;
                if let Some(notice) = notice {
                    self.hand_over(notice);
                }
                self.inner.wake.notify_waiters();
            }
        }
        Ok(())
    }

    /// Whether decisions are currently made locally.
    #[must_use]
    pub fn is_trusted(&self) -> bool {
        self.core().is_trusted(now())
    }
}

fn entitlements_path(key: &Key) -> String {
    match key.tenant {
        Some(tenant) => format!("/v1/entitlements/{}/{tenant}", key.subject),
        None => format!("/v1/entitlements/{}", key.subject),
    }
}

async fn checked(response: reqwest::Response) -> Result<reqwest::Response, Error> {
    if response.status().is_success() {
        Ok(response)
    } else {
        Err(Error::Status {
            status: response.status().as_u16(),
            body: response.text().await.unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use konklav_relying::{Config, Need};
    use tokio::sync::Notify;
    use tracing::span;

    use super::{ClientConfig, RelyingClient, now, registered_scope_path};

    /// Counts this crate's warnings, and tells when there are a hundred.
    struct Warnings {
        count: Arc<AtomicUsize>,
        many: Arc<Notify>,
    }

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::WARN && metadata.target().starts_with("konklav")
        }

        fn event(&self, _: &tracing::Event<'_>) {
            if self.count.fetch_add(1, Ordering::Relaxed) + 1 == 100 {
                self.many.notify_one();
            }
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

        fn enter(&self, _: &span::Id) {}

        fn exit(&self, _: &span::Id) {}
    }

    // The core asks for a failed fetch again at once, and for a JWKS until
    // it lands: with Konklav down, background work polled without a pause.
    // r[verify relying.cache.background-backoff]
    #[tokio::test(start_paused = true)]
    async fn background_work_backs_off_while_fetches_fail() {
        // Nowhere to send to, so every fetch fails at once.
        let client = RelyingClient::new(ClientConfig {
            relying_url: "no url".into(),
            subject_url: "no url".into(),
            key_id: "key".into(),
            secret: "secret".into(),
            core: Config::default(),
        });
        let (count, many) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        let _counting = tracing::subscriber::set_default(Warnings {
            count: count.clone(),
            many: many.clone(),
        });
        let work = tokio::spawn(async move { client.run_work().await });

        let minute = Duration::from_secs(60);
        let spun = tokio::time::timeout(minute, many.notified()).await;
        work.abort();
        assert!(spun.is_err(), "polled again at once after each failure");
        // Waits from 250 ms doubling to 10 s, each drawn from its upper half.
        let failed = count.load(Ordering::Relaxed);
        assert!((10..=18).contains(&failed), "{failed} fetches in a minute");
    }

    // The core asks for no second JWKS while it takes one to be in flight,
    // so a fetch dropped with its request must not stay in flight for ever.
    // r[verify item.relying-client.fetch-reported]
    #[tokio::test]
    async fn a_fetch_dropped_with_its_request_is_reported_as_failed() {
        // Accepts connections and says nothing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = RelyingClient::new(ClientConfig {
            relying_url: url.clone(),
            subject_url: url,
            key_id: "key".into(),
            secret: "secret".into(),
            core: Config::default(),
        });
        assert_eq!(client.core().poll_work(now()).fetch, [Need::Jwks]);
        assert_eq!(client.core().poll_work(now()).fetch, [], "in flight");

        let fetch = client.fetch(&Need::Jwks);
        let dropped = tokio::time::timeout(Duration::from_millis(50), fetch).await;
        assert!(dropped.is_err(), "still waiting when it was dropped");
        assert_eq!(client.core().poll_work(now()).fetch, [Need::Jwks]);
    }

    // `..` percent-encoded is still a dot segment to a URL: the request for
    // `document/..` went to `/v1/registered-scopes/`.
    // r[verify item.relying-client.path-segments]
    #[test]
    fn scope_ids_never_retarget_the_request() {
        let addressed = |kind, id| {
            let path = registered_scope_path(kind, id)?;
            let url = reqwest::Url::parse(&format!("http://konklav{path}")).unwrap();
            Some(url.path().to_owned())
        };
        assert_eq!(
            addressed("document", "a/b ..?").as_deref(),
            Some("/v1/registered-scopes/document/a%2Fb%20%2E%2E%3F")
        );
        assert_eq!(
            addressed("document", "...").as_deref(),
            Some("/v1/registered-scopes/document/%2E%2E%2E")
        );
        for unnameable in ["", ".", ".."] {
            assert_eq!(addressed("document", unnameable), None);
            assert_eq!(addressed(unnameable, "d-1"), None);
        }
    }
}
