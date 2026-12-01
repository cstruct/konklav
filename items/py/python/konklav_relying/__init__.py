"""
Decide Konklav authorization locally.

`RelyingClient` wraps the relying core (written in Rust, shared with every
other binding) and does its I/O with httpx on asyncio: it logs in as a
service principal, follows the change feed, keeps caches warm in the
background, and answers `decide` locally, falling back to Konklav's check
API whenever the core says its caches can't be trusted.

```python
client = RelyingClient(
    relying_url="https://konklav:8081",
    subject_url="https://konklav:8080",
    key_id=key_id,
    secret=secret,
    issuer="https://auth.example",
    audiences={"api", "app"},
)
await client.start()
decision = await client.decide(token, {"tenant": ["project:read"]})
if decision["decision"] != "allow":
    ...
```

For sender-constrained (DPoP) tokens, pass the request's raw headers and
the public URL the client addressed (behind a proxy, not the upstream URL):

```python
decision = await client.decide_request(
    authorization=request.headers["authorization"],
    dpop=request.headers.get("dpop"),
    method=request.method,
    url=public_url,
    requirements={"tenant": ["project:read"]},
)
```

`audiences` are the audiences this relying system accepts: a token is
valid for any of them, and `AccessToken.aud` says which it carries.
`audience="api"` is short for `audiences={"api"}`.

A decision denied with reason `invalid_dpop_proof` should be answered with
401 and `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.

Route policies (`Policy`, in `konklav_relying.policy`) declare an
operation's requirements once per route or router and resolve them per
request; `decide_typed`, `decide_request_typed`, `verify_typed` and
`verify_request_typed` return `Decision` and `AccessToken` instead of JSON:

```python
policy = Policy.merge(router_policy, route_policy)
decision = await client.decide_typed(token, policy.requirements({"project": project_id}))
if not decision.allowed:
    ...
```

`RateLimit` (in `konklav_relying.rate_limit`) bounds how often events may
happen per key, through a Redis rate-limit store with the `redis` extra
and in memory always:

```python
login = RateLimit("login", [RateLimitWindow(size=5, period=timedelta(minutes=1))])
await login.add(email)  # raises RateLimited
```

A relying system that keeps data about subjects hears of erasures through
`on_erasure`, and catches up with `erased_subjects`:

```python
async def on_erasure(notice: Erased | ErasuresMissed) -> None:
    if isinstance(notice, Erased):
        await delete_everything_about(notice.subject)
    else:
        for erased in await client.erased_subjects(since=my_stored_watermark()):
            await delete_everything_about(erased.subject)

client = RelyingClient(..., on_erasure=on_erasure)
```
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import random
import threading
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import Any

import httpx

from konklav_relying._core import Core
from konklav_relying.fake_ids import fake_uuid7
from konklav_relying.pacing import Pacing, paced
from konklav_relying.policy import MissingScopeId, Policy, PolicyError, Requirements, StepUp
from konklav_relying.rate_limit import RateLimit, RateLimited, RateLimitWindow
from konklav_relying.results import (
    AcceptedRequest,
    AccessToken,
    Actor,
    Confirmation,
    Decision,
    DenyReason,
    Erased,
    ErasureNotice,
    ErasuresMissed,
    Obligation,
    erasure_notice,
)

__all__ = [
    "AcceptedRequest",
    "AccessToken",
    "Actor",
    "Confirmation",
    "Core",
    "Decision",
    "DenyReason",
    "Erased",
    "ErasureNotice",
    "ErasuresMissed",
    "InvalidDpopProof",
    "KonklavError",
    "MissingScopeId",
    "Obligation",
    "Pacing",
    "Policy",
    "PolicyError",
    "RateLimit",
    "RateLimitWindow",
    "RateLimited",
    "RelyingClient",
    "Requirements",
    "StepUp",
    "fake_uuid7",
    "paced",
]

_log = logging.getLogger(__name__)

_DecisionJson = dict[str, Any]


class KonklavError(Exception):
    """Konklav could not be reached or answered with an error. Treat as deny."""


class InvalidDpopProof(Exception):
    """
    The token was refused for its DPoP proof or authorization scheme.
    Answer with 401 and `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.
    """


_REQUEST_TIMEOUT = 10.0
"""Seconds connecting to Konklav may take, and any request but the feed."""


_FETCH_BACKOFF_MIN = 0.25
"""Seconds: the shortest wait after background work in which a fetch failed."""
_FETCH_BACKOFF_MAX = 10.0
"""Seconds: the longest."""

_sleep = asyncio.sleep


def _fetch_backoff(failures: int) -> float:
    """
    How long background work waits after a fetch failed, in seconds: twice
    as long for each of the `failures` in a row before it, up to the longest
    wait, and drawn from its upper half so that hosts that lost Konklav
    together don't all come back at once.
    """
    full = min(_FETCH_BACKOFF_MIN * 2 ** min(failures, 16), _FETCH_BACKOFF_MAX)
    return random.uniform(full / 2, full)


def _now() -> int:
    return time.time_ns() // 1_000_000


def _presented(authorization: str, dpop: str | None, method: str, url: str) -> str:
    return json.dumps(
        {
            "authorization": authorization,
            "dpop": dpop,
            "request": {"method": method, "url": url},
        }
    )


# r[impl item.py.audiences]
def _audiences(audience: str | None, audiences: Collection[str] | None) -> list[str]:
    if (audience is None) == (audiences is None):
        raise TypeError("pass either audience or audiences")
    if audiences is None:
        assert audience is not None
        return [audience]
    if isinstance(audiences, str):
        raise TypeError("audiences takes a collection of strings, not a string")
    if not audiences:
        raise ValueError("audiences is empty, so no token would be accepted")
    return sorted(set(audiences))


# r[impl item.py.path-segments]
def _registered_scope_path(kind: str, id: str) -> str | None:
    """
    Where Konklav answers for the registered scope `kind`/`id`, each one
    escaped path segment. `None` when a path can't name it: an empty
    segment, or `.` or `..`, which clients and proxies resolve as dot
    segments, so the request would go to another path.
    """
    if any(segment in ("", ".", "..") for segment in (kind, id)):
        return None
    return f"/v1/registered-scopes/{urllib.parse.quote(kind, safe='')}/{urllib.parse.quote(id, safe='')}"


def _role_holders_path(tenant: str, role: str) -> str | None:
    """
    Where Konklav lists the holders of `role` in `tenant`, each one escaped
    path segment; `None` when a path can't name them, as for
    `_registered_scope_path`.
    """
    if any(segment in ("", ".", "..") for segment in (tenant, role)):
        return None
    return f"/v1/role-holders/{urllib.parse.quote(tenant, safe='')}/{urllib.parse.quote(role, safe='')}"


def _token_of(authorization: str) -> str:
    """The token after the scheme, for the check API."""
    return authorization.partition(" ")[2].strip()


class RelyingClient:
    def __init__(
        self,
        *,
        relying_url: str,
        subject_url: str,
        key_id: str,
        secret: str,
        issuer: str,
        audience: str | None = None,
        audiences: Collection[str] | None = None,
        http: httpx.AsyncClient | None = None,
        on_erasure: Callable[[ErasureNotice], Awaitable[None]] | None = None,
        **config: Any,
    ) -> None:
        """
        Pass the accepted audiences as `audiences`, or one as `audience`.
        `config` tunes the relying core (`Config` in the Rust crate), such
        as `entitlement_ttl_ms`.

        `on_erasure` is awaited, one notice at a time, with each `Erased`
        subject the change feed reports, so the relying system can remove
        its own data about it, and with `ErasuresMissed` when some may have
        been missed, which includes every start: the client can't know
        what happened while it wasn't running. The same erasure may arrive
        more than once. A notice whose handler raises is logged and not
        repeated, and notices are lost with the process, so a relying
        system that must not miss one keeps the time it has handled
        erasures up to in its own storage and reads `erased_subjects` from
        there on `ErasuresMissed`.
        """
        self._relying_url = relying_url.rstrip("/")
        self._subject_url = subject_url.rstrip("/")
        self._key_id = key_id
        self._secret = secret
        # r[impl item.py.http]
        self._http = http or httpx.AsyncClient(timeout=httpx.Timeout(_REQUEST_TIMEOUT))
        # The feed's stream stays open, so only its silence is bounded: by
        # when the core stops trusting it anyway (`relying.fallback.lag`).
        silence = config.get("heartbeat_ms", 10_000) * config.get("missed_heartbeats", 3)
        self._feed_timeout = httpx.Timeout(_REQUEST_TIMEOUT, read=max(silence, 1) / 1000)
        self._audiences = _audiences(audience, audiences)
        self._core = Core(json.dumps({"issuer": issuer, "audiences": self._audiences, **config}))
        # Decisions are synchronous calls into Rust; the lock only guards
        # against threads sharing one client.
        self._lock = threading.Lock()
        self._token: tuple[str, int] | None = None
        self._token_lock = asyncio.Lock()
        self._wake = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []
        self._on_erasure = on_erasure
        self._erasures: asyncio.Queue[ErasureNotice] = asyncio.Queue()

    # -- lifecycle --------------------------------------------------------

    async def start(self) -> None:
        """Start following the feed and refreshing caches in the background."""
        self._tasks = [
            asyncio.create_task(self._run_feed(), name="konklav-feed"),
            asyncio.create_task(self._run_work(), name="konklav-work"),
        ]
        if self._on_erasure is not None:
            self._tasks.append(asyncio.create_task(self._run_erasures(self._on_erasure), name="konklav-erasures"))

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks = []

    @property
    def audiences(self) -> frozenset[str]:
        """The audiences this client accepts tokens for."""
        return frozenset(self._audiences)

    def is_trusted(self) -> bool:
        with self._lock:
            return self._core.is_trusted(_now())

    # -- decisions --------------------------------------------------------

    async def decide(self, token: str, requirements: Mapping[str, Any]) -> _DecisionJson:
        """
        Decide `requirements` for a bearer access token presented to this
        system. A sender-constrained (DPoP) token is denied: use
        `decide_request`.

        Returns a decision such as `{"decision": "allow"}`. Raises
        `KonklavError` when no decision can be reached; callers must deny.
        """
        encoded = json.dumps(requirements)
        return await self._decide(
            token, requirements, lambda: self._core.decide(token, encoded, _now())
        )

    async def decide_request(
        self,
        *,
        authorization: str,
        dpop: str | None,
        method: str,
        url: str,
        requirements: Mapping[str, Any],
    ) -> _DecisionJson:
        """
        Decide `requirements` for a request's raw `Authorization` and `DPoP`
        headers. `url` is the URL the client addressed. Bearer and
        sender-constrained tokens both work.
        """
        presented = _presented(authorization, dpop, method, url)
        encoded = json.dumps(requirements)
        return await self._decide(
            _token_of(authorization),
            requirements,
            lambda: self._core.decide_presented(presented, encoded, _now()),
            presented,
        )

    async def _decide(
        self,
        token: str,
        requirements: Mapping[str, Any],
        ask: Callable[[], str],
        presented: str | None = None,
    ) -> _DecisionJson:
        for _ in range(4):
            with self._lock:
                outcome = json.loads(ask())
            if outcome["outcome"] == "decided":
                return outcome["decision"]
            needs = outcome["needs"]
            if any(need["need"] == "check" for need in needs):
                # The core has checked any DPoP proof; the check API takes
                # the token alone.
                decision = await self._check(token, requirements)
                if presented is None:
                    return decision
                # The proof is used once the check API vouches for the token.
                with self._lock:
                    checked = json.loads(self._core.on_check_presented(presented, json.dumps(decision), _now()))
                return checked["decision"]
            await asyncio.gather(*(self._fetch(need) for need in needs))
        raise KonklavError("could not reach a decision")

    # r[impl relying.decision.subject]
    # r[impl relying.decision.subject.fail-closed]
    async def decide_for_subject(self, subject: str, tenant: str, requirements: Mapping[str, Any]) -> _DecisionJson:
        """
        Decide `requirements` for `subject` in `tenant` (both ids) without a
        token, from the entitlement set this client fetches and caches for
        them, as it does for tokens. It only answers whether they may; it
        doesn't act on their behalf.

        Anything only a token carries is unmet: it is decided as for a
        `tenant` token whose session carries no flags and no
        authentication, so a required session flag is denied as missing,
        and a required step-up as `no_token`.

        Raises `KonklavError` while the caches can't be trusted, as before
        the feed connects (the check API decides for tokens only, so there
        is nothing to fall back to), or when a fetch fails. Callers must
        deny.
        """
        encoded = json.dumps(requirements)
        for _ in range(4):
            with self._lock:
                outcome = json.loads(self._core.decide_for_subject(subject, tenant, encoded, _now()))
            if outcome["outcome"] == "decided":
                return outcome["decision"]
            needs = outcome["needs"]
            if any(need["need"] == "check" for need in needs):
                raise KonklavError("the relying caches can't be trusted yet")
            await asyncio.gather(*(self._fetch(need) for need in needs))
        raise KonklavError("could not reach a decision")

    # -- typed results ----------------------------------------------------

    # r[impl item.py.typed.compatible]
    async def decide_typed(self, token: str, requirements: Mapping[str, Any]) -> Decision:
        """`decide`, returning a `Decision`."""
        return Decision.from_json(await self.decide(token, requirements))

    async def decide_request_typed(
        self,
        *,
        authorization: str,
        dpop: str | None,
        method: str,
        url: str,
        requirements: Mapping[str, Any],
    ) -> Decision:
        """`decide_request`, returning a `Decision`."""
        return Decision.from_json(
            await self.decide_request(
                authorization=authorization, dpop=dpop, method=method, url=url, requirements=requirements
            )
        )

    async def decide_for_subject_typed(self, subject: str, tenant: str, requirements: Mapping[str, Any]) -> Decision:
        """`decide_for_subject`, returning a `Decision`."""
        return Decision.from_json(await self.decide_for_subject(subject, tenant, requirements))

    async def verify_typed(self, token: str) -> AccessToken | None:
        """`verify`, returning an `AccessToken`."""
        claims = await self.verify(token)
        return None if claims is None else AccessToken.from_claims(claims)

    async def verify_request_typed(
        self, *, authorization: str, dpop: str | None, method: str, url: str
    ) -> AccessToken | None:
        """`verify_request`, returning an `AccessToken`."""
        claims = await self.verify_request(authorization=authorization, dpop=dpop, method=method, url=url)
        return None if claims is None else AccessToken.from_claims(claims)

    # r[impl relying.verify.accepted-presentation]
    # r[impl item.py.accepted-request]
    async def accept_request(
        self, *, authorization: str, dpop: str | None, method: str, url: str
    ) -> AcceptedRequest | None:
        """
        `verify_request_typed` for a request you decide afterwards: verifies
        the token, its session and its DPoP proof, and returns the verified
        token with the presentation to pass to `decide_accepted`, which
        doesn't check the proof again. Returns None if the token isn't
        valid; raises `InvalidDpopProof` and `KonklavError` as
        `verify_request` does.
        """
        presented = _presented(authorization, dpop, method, url)
        token = _token_of(authorization)
        for _ in range(4):
            with self._lock:
                outcome = json.loads(self._core.accept_presented(presented, _now()))
            match outcome["outcome"]:
                case "accepted":
                    claims = outcome["claims"]
                case "check":
                    # Held until this request is answered: released unless
                    # the check API vouches for the token and the proof is
                    # still unused.
                    confirmed = False
                    try:
                        claims = await self._verify_centrally(token)
                        if claims is None:
                            return None
                        with self._lock:
                            confirmed = self._core.confirm_presented(presented, _now())
                        if not confirmed:
                            raise InvalidDpopProof("the DPoP proof or scheme is invalid")
                    finally:
                        if not confirmed:
                            with self._lock:
                                self._core.release_accepted(json.dumps(outcome["presentation"]))
                case "invalid":
                    return None
                case "invalid_proof":
                    raise InvalidDpopProof("the DPoP proof or scheme is invalid")
                case _:
                    await asyncio.gather(*(self._fetch(need) for need in outcome["needs"]))
                    continue
            return AcceptedRequest(
                token=AccessToken.from_claims(claims),
                presentation=json.dumps(outcome["presentation"]),
                access_token=token,
            )
        raise KonklavError("could not verify the token")

    # r[impl relying.verify.route-authority]
    async def decide_accepted(
        self, accepted: AcceptedRequest, requirements: Mapping[str, Any], *, route: bool = False
    ) -> _DecisionJson:
        """
        Decide `requirements` for a request `accept_request` accepted, as
        often as the request needs. Its session is checked each time; its
        proof isn't. A request released, or accepted too long ago, is denied
        with `invalid_token`.

        `route=True` marks the route decision: what its allow vouches for is
        kept as the request's route authority, and every other decision is
        made with it, locally or through the check API alike.
        """
        encoded = json.dumps(requirements)
        presentation = accepted.presentation
        for _ in range(4):
            with self._lock:
                outcome = json.loads(self._core.decide_accepted(presentation, encoded, _now(), route=route))
            if outcome["outcome"] == "decided":
                return outcome["decision"]
            needs = outcome["needs"]
            if any(need["need"] == "check" for need in needs):
                with self._lock:
                    authority = json.loads(self._core.route_authority(presentation, _now(), route=route))
                decision = await self._check(accepted.access_token, requirements, route_authority=authority)
                with self._lock:
                    checked = json.loads(
                        self._core.on_check_accepted(presentation, json.dumps(decision), _now(), route=route)
                    )
                return checked["decision"]
            await asyncio.gather(*(self._fetch(need) for need in needs))
        raise KonklavError("could not reach a decision")

    async def decide_accepted_typed(
        self, accepted: AcceptedRequest, requirements: Mapping[str, Any], *, route: bool = False
    ) -> Decision:
        """`decide_accepted`, returning a `Decision`."""
        return Decision.from_json(await self.decide_accepted(accepted, requirements, route=route))

    # r[impl item.py.accepted-request]
    def release_accepted(self, accepted: AcceptedRequest) -> None:
        """
        Release a request `accept_request` accepted, once it is answered: it
        decides nothing more, and its room is free for another.
        """
        with self._lock:
            self._core.release_accepted(accepted.presentation)

    async def verify(self, token: str) -> dict[str, Any] | None:
        """
        Verify a bearer token and its session; return its claims, or None if
        it is not valid. Raises `KonklavError` when it can't be verified now,
        and `InvalidDpopProof` for a sender-constrained token: use
        `verify_request` for those.
        """
        return await self._verify(token, lambda: self._core.verify(token, _now()))

    async def verify_request(
        self, *, authorization: str, dpop: str | None, method: str, url: str
    ) -> dict[str, Any] | None:
        """
        `verify` for a request's raw `Authorization` and `DPoP` headers, like
        `decide_request`. Raises `InvalidDpopProof` when the proof or scheme
        is wrong.
        """
        presented = _presented(authorization, dpop, method, url)
        return await self._verify(
            _token_of(authorization),
            lambda: self._core.verify_presented(presented, _now()),
            presented,
        )

    async def _verify(
        self, token: str, ask: Callable[[], str], presented: str | None = None
    ) -> dict[str, Any] | None:
        for _ in range(4):
            with self._lock:
                outcome = json.loads(ask())
            if outcome["outcome"] == "verified":
                return outcome["claims"]
            if outcome["outcome"] == "invalid":
                return None
            if outcome["outcome"] == "invalid_proof":
                raise InvalidDpopProof("the DPoP proof or scheme is invalid")
            if any(need["need"] == "check" for need in outcome["needs"]):
                claims = await self._verify_centrally(token)
                if claims is not None and presented is not None:
                    # The proof is used once the check API vouches for the token.
                    with self._lock:
                        confirmed = self._core.confirm_presented(presented, _now())
                    if not confirmed:
                        raise InvalidDpopProof("the DPoP proof or scheme is invalid")
                return claims
            await asyncio.gather(*(self._fetch(need) for need in outcome["needs"]))
        raise KonklavError("could not verify the token")

    async def _verify_centrally(self, token: str) -> dict[str, Any] | None:
        decision = await self._check(token, {"token_kinds": ["partial", "identity", "tenant", "reset_password", "invite"]})
        if decision.get("reason") == "invalid_token":
            return None
        # The check API vouched for the token; read its claims.
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))

    async def entitlements(self, subject: str, tenant: str | None) -> dict[str, Any]:
        """The entitlement set of `subject` in `tenant` (global only when None)."""
        for _ in range(3):
            with self._lock:
                outcome = json.loads(self._core.entitlements(subject, tenant, _now()))
            if outcome["outcome"] == "ready":
                return outcome["set"]
            needs = [need for need in outcome["needs"] if need["need"] != "check"]
            if not needs:
                path = f"/v1/entitlements/{subject}" + (f"/{tenant}" if tenant else "")
                return _checked(await self._get(path)).json()
            await asyncio.gather(*(self._fetch(need) for need in needs))
        raise KonklavError("could not load entitlements")

    async def events(self, after: int, kinds: list[str] | None = None, limit: int = 100) -> dict[str, Any]:
        """
        A page of the change feed after `after`: `{"events": [...], "next":
        cursor, "reset": bool}`. For consumers that keep their own cursor,
        such as a delivery worker.
        """
        query = f"?after={after}&limit={limit}"
        if kinds:
            query += "&kinds=" + ",".join(kinds)
        return _checked(await self._get(f"/v1/events/batch{query}")).json()

    async def erased_subjects(self, since: int | None = None) -> list[Erased]:
        """
        Every subject Konklav erased at or after `since` (Unix seconds), or
        ever when `None`, in the order they were erased. Unlike the feed,
        this reaches back however long the relying system was away.
        """
        erased: list[Erased] = []
        after: str | None = None
        while True:
            query = "?limit=1000"
            if since is not None:
                query += f"&since={since}"
            if after is not None:
                query += f"&after={after}"
            page = _checked(await self._get(f"/v1/erased-subjects{query}")).json()
            erased.extend(Erased.from_json(entry) for entry in page["subjects"])
            after = page.get("next")
            if after is None:
                return erased

    async def role_holders(self, tenant: str, role: str) -> list[str]:
        """
        The subject ids that hold `role` in `tenant` now (a tenant id, a
        tenant key, or `root` for a global role), in order: active subjects
        whose active membership of the active tenant has an assignment of
        the role that isn't at a scope, or a global assignment of a global
        role. Disabled and erased subjects are left out.

        The service principal needs `konklav:tenant:holders` in the tenant,
        through its membership there, or globally. Raises `KonklavError`
        when Konklav refuses (403, also for a tenant that doesn't exist) or
        the tenant has no such role (404), as it does for a tenant or role
        no path can name. Reads every page.
        """
        path = _role_holders_path(tenant, role)
        if path is None:
            raise KonklavError("konklav answered 404: no path can name this tenant and role")
        holders: list[str] = []
        after: str | None = None
        while True:
            query = "?limit=1000" if after is None else f"?limit=1000&after={after}"
            page = _checked(await self._get(f"{path}{query}")).json()
            holders.extend(str(subject) for subject in page["subjects"])
            after = page.get("next")
            if after is None:
                return holders

    async def await_cursor(self, cursor: int, timeout: float = 5.0) -> bool:
        """Wait until this client reflects every change up to `cursor`."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._core.await_cursor(cursor):
                    return True
            self._wake.set()
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.02)

    # -- I/O --------------------------------------------------------------

    async def _bearer(self) -> str:
        async with self._token_lock:
            if self._token and self._token[1] > _now():
                return self._token[0]
            response = await self._http.post(
                f"{self._subject_url}/v1/login/secret-key",
                json={"key_id": self._key_id, "secret": self._secret},
            )
            body = _checked(response).json()
            # Renew at 80% of the lifetime.
            self._token = (body["access_token"], _now() + body["expires_in"] * 800)
            return self._token[0]

    async def _get(self, path: str) -> httpx.Response:
        headers = {"authorization": f"Bearer {await self._bearer()}"}
        return await self._http.get(f"{self._relying_url}{path}", headers=headers)

    async def _check(
        self, token: str, requirements: Mapping[str, Any], *, route_authority: Mapping[str, Any] | None = None
    ) -> _DecisionJson:
        headers = {"authorization": f"Bearer {await self._bearer()}"}
        body: dict[str, Any] = {"token": token, "requirements": requirements, "audiences": self._audiences}
        if route_authority is not None:
            # A later decision of an accepted request (`authz.api.check-route-authority`).
            body["route_authority"] = route_authority
        response = await self._http.post(f"{self._relying_url}/v1/check", json=body, headers=headers)
        body = _checked(response).json()
        body.pop("revision", None)
        return body

    # r[impl item.py.fetch-reported]
    async def _fetch(self, need: Mapping[str, Any]) -> None:
        try:
            await self._fetch_inner(need)
        except BaseException:
            # Also a fetch cancelled with its request: the core takes it to
            # be in flight until it hears otherwise.
            with self._lock:
                self._core.on_fetch_failed(json.dumps(need))
            raise

    async def _fetch_inner(self, need: Mapping[str, Any]) -> None:
        kind = need["need"]
        if kind == "jwks":
            response = _checked(await self._get("/.well-known/jwks.json"))
            with self._lock:
                self._core.on_jwks(response.text, _now())
        elif kind == "session":
            response = await self._get(f"/v1/session-states/{need['session']}")
            if response.status_code == 404:
                with self._lock:
                    self._core.on_session_unknown(need["session"])
            else:
                text = _checked(response).text
                with self._lock:
                    self._core.on_session(text)
        elif kind == "entitlements":
            key = need["key"]
            path = f"/v1/entitlements/{key['subject']}"
            if key.get("tenant"):
                path += f"/{key['tenant']}"
            response = _checked(await self._get(path))
            with self._lock:
                self._core.on_entitlements(response.text, _now())
        elif kind == "registered_scope":
            path = _registered_scope_path(need["kind"], need["id"])
            if path is None:
                # Konklav can't be asked for it, so it holds no such scope.
                with self._lock:
                    self._core.on_registered_scope_unknown(need["kind"], need["id"], _now())
                return
            response = await self._get(path)
            if response.status_code == 404:
                with self._lock:
                    self._core.on_registered_scope_unknown(need["kind"], need["id"], _now())
            else:
                text = _checked(response).text
                with self._lock:
                    self._core.on_registered_scope(text, _now())

    # r[impl relying.cache.background-backoff]
    async def _run_work(self) -> None:
        failures = 0
        while True:
            with self._lock:
                work = json.loads(self._core.poll_work(_now()))
            failed = False
            for need in work["fetch"]:
                try:
                    await self._fetch(need)
                except Exception:
                    _log.warning("background fetch failed: %s", need, exc_info=True)
                    failed = True
            if failed:
                # The core asks for a failed fetch again at once: with
                # Konklav down that would spin.
                await _sleep(_fetch_backoff(failures))
                failures += 1
                continue
            failures = 0
            if work["fetch"]:
                continue
            wait = max(work["next_poll_at"] - _now(), 1) / 1000
            self._wake.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout=wait)

    # r[impl relying.erasure.notify]
    # r[impl relying.erasure.reset]
    async def _run_erasures(self, handler: Callable[[ErasureNotice], Awaitable[None]]) -> None:
        while True:
            notice = await self._erasures.get()
            try:
                await handler(notice)
            except asyncio.CancelledError:
                raise
            except Exception:
                _log.exception("the erasure handler failed for %r", notice)

    async def _run_feed(self) -> None:
        backoff = 0.25
        while True:
            try:
                await self._follow_feed()
                backoff = 0.25
            except asyncio.CancelledError:
                raise
            except Exception:
                _log.warning("change feed disconnected", exc_info=True)
            with self._lock:
                self._core.on_feed_lost()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 10.0)

    async def _follow_feed(self) -> None:
        headers = {"authorization": f"Bearer {await self._bearer()}"}
        with self._lock:
            cursor = self._core.feed_cursor()
        if cursor is not None:
            headers["last-event-id"] = str(cursor)
        url = f"{self._relying_url}/v1/events"
        async with self._http.stream("GET", url, headers=headers, timeout=self._feed_timeout) as response:
            _checked(response)
            with self._lock:
                self._core.on_feed_connected(_now())
            self._wake.set()
            data: list[str] = []
            async for line in response.aiter_lines():
                if line.startswith("data:"):
                    data.append(line[5:].strip())
                elif line == "":
                    notice = None
                    with self._lock:
                        if data:
                            notice = self._core.on_feed_event("".join(data), _now())
                        else:
                            # A heartbeat comment.
                            self._core.on_feed_activity(_now())
                    if notice is not None and self._on_erasure is not None:
                        self._erasures.put_nowait(erasure_notice(json.loads(notice)))
                    data = []
                    self._wake.set()


def _checked(response: httpx.Response) -> httpx.Response:
    if response.is_success:
        return response
    raise KonklavError(f"konklav answered {response.status_code}: {response.text}")
