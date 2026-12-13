# Federation

OpenID Connect in both directions: Konklav signing subjects in through
identity providers, and Konklav acting as an OpenID provider for
applications and other Konklav instances. Federation between Konklav
instances builds on both and adds a few capabilities only peers have.

Status: implemented. The rationale and the decisions behind
these rules are in
[`../architecture/oidc-and-federation.md`](../architecture/oidc-and-federation.md).

## Identity providers

r[federation.idp.config]
Each identity provider MUST be configured with an issuer, a client id,
client authentication from secret configuration (a client secret or a
private key), requested scopes, claim mapping rules and a provisioning
policy. Endpoints and keys MUST come from the issuer's discovery document
unless they are pinned in configuration.

r[federation.idp.code-flow]
Federated login MUST use the authorization code flow with PKCE (`S256`).
The `state`, `nonce` and code verifier MUST be kept as a single-use
challenge bound to the browser that started the login. Implicit and hybrid
flows MUST NOT be supported.

r[federation.idp.id-token]
An ID token MUST be rejected unless its signature verifies against the
provider's keys with an asymmetric algorithm, and its `iss`, `aud`, `azp`
(when present), `exp`, `iat` and `nonce` match. `alg: none` and symmetric
algorithms MUST be refused.

r[federation.idp.userinfo]
When the provider's discovery document names a `userinfo_endpoint` and the
token response carries an access token, the provider's UserInfo response
MUST be fetched with it and its claims added to the ID token's, for linking,
provisioning and claim mapping. The ID token's claims MUST win where both
hold one. The login MUST fail if the UserInfo request fails or its `sub`
differs from the ID token's.

r[federation.github]
An identity provider of kind `github` MUST sign people in through GitHub's
OAuth 2.0 authorization code flow, with the `state`, PKCE verifier and
browser binding of `federation.idp.code-flow`, at
`{issuer}/login/oauth/authorize` and `{issuer}/login/oauth/access_token`.
A token response that carries an `error` MUST fail the login, whatever its
status. Configuration that needs an ID token or discovery (`require_acr`,
`max_age_seconds`, `methods`, `pinned_jwks_file`, `peering`, `workloads`)
MUST be refused for such a provider.

r[federation.github.identity]
A GitHub login's `sub` MUST be the account's numeric `id` from `GET /user`,
never its login or an email address, which can change hands. When the
scopes include `user:email` or `user`, its email MUST be the primary address
from `GET /user/emails`, verified only when GitHub reports it verified;
otherwise it MUST be the profile's public address, if any, unverified.
The login, name, avatar and profile URL MUST be offered as the claims
`preferred_username`, `name`, `picture` and `profile`.

r[federation.github.groups]
When a GitHub provider's scopes include `read:org`, the login's `groups`
claim MUST list the organizations the person belongs to by login, and their
teams as `<organization>/<team slug>`. Without `read:org` there MUST be no
`groups` claim.

r[federation.jwks-refresh]
A token naming a key the provider's cached keys lack MAY cause the keys to
be fetched again, but at most once a minute per provider, so tokens with
made-up key ids can't make Konklav fetch the provider's keys on every
request.

r[federation.local-mfa]
Each identity provider's configuration MUST state how many local MFA
factors a sign-in through it needs, with no default. When it needs any, the
federated credential MUST require them, and the browser MUST get a partial
session, with no refresh token until MFA completes, that it completes with
MFA as after a password login.

r[federation.credential]
A federated credential MUST be identified by the provider and the
provider's `sub`, never by an email address or another mutable claim.

r[federation.linking]
A federated credential MUST only be linked to an existing subject while that
subject is signed in, or when the provider's policy allows linking by an
email address that the provider reports as verified and whose domain the
policy allows. Unverified claims MUST NOT link accounts.

r[federation.provisioning]
A federated login without a linked subject MUST create one only if the
provider's provisioning policy allows it; otherwise it MUST fail without
revealing whether a matching subject exists.

r[federation.methods]
The provider's `amr` and `acr` values MUST be mapped to Konklav
authentication methods through configuration; unmapped values MUST NOT be
credited. A provider MAY be configured to require `acr_values` and a
`max_age`, and a login whose ID token doesn't satisfy them MUST fail.

r[federation.session]
A federated login MUST create an ordinary Konklav session. The provider's
tokens MUST NOT be passed to relying systems, and the provider's refresh
token MUST NOT be stored unless configuration requires it.

r[federation.pass-claims]
A provider MAY be configured with claims to pass on, grouped by the scope
they are served under, such as `profile (name locale)`. Konklav's own claims
MUST NOT be passed. Konklav MUST keep the passed claims only on the session
the federated login started and on the client sessions started from it,
replacing them at each federated login, and serve them from userinfo for
granted scopes and requested claims. A claims hook's value MUST win over a
passed one.

r[federation.session-lifetime]
Each provider MUST be able to cap the lifetime of sessions it creates,
independently of the instance-wide session lifetime.

## Claim mapping

r[federation.mapping.rules]
Claim mapping rules MUST be able to grant global roles, memberships and
tenant roles based on claim values, and MUST be re-evaluated at every
federated login.

r[federation.mapping.managed]
Grants created by claim mapping MUST record the provider that manages them.
Re-evaluation MUST remove managed grants that no longer match and MUST NOT
change grants that the provider doesn't manage.

## OpenID provider

r[oidc.provider.discovery]
When the provider role is enabled, Konklav MUST publish an OpenID Provider
discovery document listing only the endpoints, grants, algorithms and claims
it supports.

r[oidc.provider.jwks]
The key set the discovery document names MUST be served on the
subject-facing surface, where the issuer is, as well as on the relying
surface, so clients that can reach only the issuer can verify ID tokens.

r[oidc.provider.clients]
OIDC clients MUST be control-plane resources with a caller-supplied id, a
type (`confidential` or `public`), registered redirect URIs, allowed grants
and scopes, the audience of their access tokens, and the claims they may
receive. Redirect URIs MUST match exactly.

r[oidc.provider.client-urls]
A client's redirect URIs, post-logout redirect URIs, login URL and
back-channel logout URI MUST be refused when written unless they are
absolute `https` URLs, or plain `http` URLs on a loopback host (`localhost`,
a name under it, `127.0.0.0/8` or `::1`). A development configuration
(`r[platform.config.published-secrets]`) MAY register plain `http` URLs on
any host. No other scheme MUST ever be accepted, and redirect URIs MUST NOT
have fragments. Registrations stored before this rule MUST stay readable
and usable.

r[oidc.provider.cors]
The discovery document and the key set MUST allow cross-origin reads from
any origin. The token, revocation and userinfo endpoints MUST allow
cross-origin requests, and answer their preflights, only from an origin of
a redirect URI of an active public client, without allowing credentials.
Other endpoints and origins MUST NOT get CORS headers.

r[oidc.provider.client-audience]
A client's audience MUST NOT be Konklav's own access-token audience, so
tokens issued to a client are never accepted by Konklav's own surfaces.

r[oidc.provider.error-page]
An authorization request whose error can't be sent to the client, because
its client or redirect URI isn't known good, MUST be answered with a
human-readable page, never a redirect.

r[oidc.provider.code-flow]
The authorization endpoint MUST accept requests by `GET` and by form
`POST`. It MUST require PKCE (`S256`) from every client, unless a
confidential client is registered without it. A token request MUST present
a `code_verifier` exactly when the authorization request sent a
`code_challenge`. Authorization codes MUST be single-use, short-lived, and
bound to the client, the redirect URI, the code challenge, the nonce, the
session and the tenant the session was in when the request was accepted. A missing `response_type` MUST be refused as
`invalid_request`, and any other than `code` as
`unsupported_response_type`.

r[oidc.provider.scopes]
An authorization request MUST include the `openid` scope. Other scopes the
client may not have MUST be dropped rather than refused, and the token
response MUST say which scopes were granted.

r[oidc.provider.request-objects]
Konklav doesn't support request objects or the `claims` parameter. A request
with `request` or `request_uri` MUST be refused with `request_not_supported`
or `request_uri_not_supported`, and discovery MUST say that none of the
three is supported.

r[oidc.provider.prompt]
The login request MUST carry the request's `prompt` and `login_hint` to the
login application. With `prompt=login`, Konklav MUST accept only a session
whose sign-in happened after the request started. A `prompt` combining
`none` with another value MUST be refused as `invalid_request`.

r[oidc.provider.login-refusal]
A login application MUST be able to refuse a login request with
`login_required`, `interaction_required`, `consent_required`,
`account_selection_required` or `access_denied`, as it must for `prompt=none`
when nobody is signed in. Konklav MUST then send that error to the client's
redirect URI, through the browser that started the request, as it would a
code.

r[oidc.provider.userinfo]
The UserInfo endpoint MUST accept `GET` and `POST`, with the access token in
the `Authorization` header or, for `POST`, in the form body. A missing or
invalid access token MUST be answered with 401 and a
`WWW-Authenticate: Bearer` challenge.

r[oidc.provider.token-errors]
Token endpoint responses MUST NOT be cached. A client that failed to
authenticate with HTTP basic credentials MUST be answered with 401 and a
`WWW-Authenticate: Basic` challenge.

r[oidc.provider.code-reuse]
Presenting an authorization code that was already exchanged MUST fail and
MUST revoke the session it was exchanged for, ending every token issued
from it.

r[oidc.provider.login-handoff]
The authorization endpoint MUST NOT render user interface. It MUST redirect
to the login URL configured for the client or the instance with an opaque
login request, which a login application completes by presenting a session
that satisfies the request (including any `max_age` and `acr_values`).
Only then MUST Konklav issue the authorization code, and only to a browser
that proves it both started the request and received its acceptance, so a
request started by one person can't be completed with another's session.

r[oidc.provider.login-page]
A deployment MAY turn on the login page, a login application built into
Konklav. The subject-facing surface MUST then serve it at `/login/`, and it
MUST be the login URL of clients that register none unless the instance
configures another. It MUST sign subjects in only through the
subject-facing surface's public endpoints, from Konklav's own origin, and
answer login requests only as other login applications do
(`oidc.provider.login-handoff`, `oidc.provider.login-refusal`). Without it,
`/login/` MUST answer 404.

r[oidc.provider.login-page.headers]
The login page's files MUST be served with a Content-Security-Policy that
allows scripts, styles and connections from Konklav's own origin only and
forbids framing, with `Referrer-Policy: no-referrer`, since its address
holds the login request, and with `X-Content-Type-Options: nosniff`.

r[oidc.provider.login-page.storage]
The login page MUST NOT keep access or refresh tokens in web storage: the
refresh token MUST be the HttpOnly cookie of a browser login, and the
access token MUST stay in the page's memory. Its sessions MUST be bound to
a non-extractable DPoP key whenever the browser can keep one.

r[oidc.provider.login-page.access-requests]
When the person signed in on the login page may not enter the tenant a login
request names and the server takes access requests, the page MUST offer to
request access to it, show the state of the person's latest request for it,
and let them withdraw a pending one, sign in as someone else, or refuse the
request with `access_denied`. With `prompt=none` it MUST show nothing and
refuse the request with `login_required`.

r[oidc.provider.login-page.link-tokens]
The login page MUST take the tokens of the links it handles from its
address's fragment only (`#reset=<token>`, `#invite=<token>`), which
browsers don't send to servers, and MUST remove them from the address and
the tab's history before it calls Konklav with them.

r[oidc.provider.login-page.password-reset]
When the deployment configures it, the login page MUST offer to send a
password reset link (`authn.reset-password`) and MUST show the same answer
whatever the address, so it reveals nothing about which accounts exist.
Opened with a reset link, it MUST let the person choose a new password and
then sign in. Without the configuration it MUST NOT offer a reset link.

r[oidc.provider.login-page.totp]
A person signed in on the login page without a login request MUST be able
to set up an authenticator app (a `totp` MFA factor): the page MUST show
the factor's seed as text, as its `otpauth://` link and as a QR code of
that link, and activate the
factor only with a code from it. When the session authenticated too long ago to change
factors (`authn.mfa.management`), the page MUST ask the person to prove
their password or a passkey again (step-up) first.

r[oidc.provider.login-page.password-change]
A person signed in on the login page without a login request MUST be able
to change their password by giving the current one and typing the new one
twice. Once it is changed, the page MUST say that they were signed out
everywhere else, since a password change ends the subject's other
sessions.

r[oidc.provider.login-page.sign-out-others]
A person signed in on the login page without a login request MUST be able
to end every other session of theirs (`session.sign-out-others`), keeping
the page's own, after confirming it.

r[oidc.provider.login-page.errors]
The login page MUST describe a failed call by its error code
(`platform.error.typed-codes`), never by the error's `message`, which may
change between releases. When Konklav answers `RATE_LIMITED` with
`Retry-After` (`platform.error.retry-after`), the page MUST show how long
until the person can try again, and MUST NOT offer to retry before then.

r[oidc.provider.login-page.passkey-autofill]
Where the deployment configures passkeys and the browser supports
conditional mediation, the login page's sign-in form MUST offer the
person's passkeys in the browser's autofill of the email field, and MUST
cancel that request before starting any other sign-in. It MUST start a new
request before the old one's ceremony expires, so a passkey chosen later
still signs in.

r[oidc.provider.login-page.passkeys]
Where the deployment configures passkeys, a person signed in on the login
page without a login request MUST be able to register a passkey under a
name, see their passkeys with when each was last used, and remove one
after confirming it. Registering and removing MUST ask the person to prove
their password or a passkey again first when the session authenticated too
long ago (`authn.passkey.management`).

r[oidc.provider.login-page.factors]
A person signed in on the login page without a login request MUST be able
to see their MFA factors and remove one after confirming it, proving their
password or a passkey again first when the session authenticated too long
ago (`authn.mfa.management`). When the deployment configures it, the page
MUST offer to set up an email-code factor, activating it only with the
code sent to its address; without the configuration it MUST NOT.

r[oidc.provider.login-page.provider-link]
When signing in through an identity provider fails because its account
isn't linked to anyone, the login page MUST offer to sign in another way
and then link that provider's account to the person signed in
(`federation.linking`), going on with any login request afterwards. A person
signed in without a login request MUST be able to link any configured
identity provider they haven't linked yet.

r[oidc.provider.login-page.passwordless]
When the deployment configures them, the login page MUST offer sign-in
with an emailed link and with a code sent by SMS, giving the same answer
whatever the address or number, so it reveals nothing about which
accounts exist. Opened with an emailed link (`#email-link=<token>`), it
MUST sign the person in with it. Without the configuration it MUST NOT
offer them.

r[oidc.provider.login-page.languages]
The login page MUST show its text in the first of the browser's preferred
languages that it has, English otherwise, and MUST mark its document with
that language.

r[oidc.provider.login-page.branding]
A deployment MAY give the login page a logo, a tab icon and an accent
colour. The server MUST read the logo and icon at startup, refuse to
start when one can't be read, is too large or isn't an image type the page
shows, and serve them under `/login/brand/` with the page's headers
(`oidc.provider.login-page.headers`). The page MUST apply them without
inline styles or scripts.

r[oidc.provider.login-page.mfa-setup]
When signing in or signing up leaves a partial session whose subject has no
active MFA factor, and the credential awaits MFA setup (`authn.mfa.setup`),
the login page MUST lead the person through setting up an authenticator
app as `oidc.provider.login-page.totp` describes, completing MFA with the
new factor's code, before going on as after any sign-in.

r[oidc.provider.login-page.invites]
Opened with an invite link, the login page MUST preview the invite
(`authn.invite.preview`) and offer to redeem it: a link-only invite signed
in, after signing in, or by signing up when the invite lets a newcomer do
so (`authn.invite.bearer`, `authn.invite.sign-up`), completing MFA before
redeeming when the account requires it (`authn.invite.mfa-first`); an
emailed invite with the password of its address (`authn.invite.redeem`).
An invite that can't be redeemed MUST be shown as expired or used, without
saying which.

r[oidc.provider.id-token]
ID tokens MUST carry `iss`, `sub` (the subject id), `aud` (the client id),
`exp`, `iat`, `auth_time`, `nonce` when one was sent, `amr`, `acr` and
`sid`, and `groups` when the client may receive it. Claims of the `email`
and `phone` scopes MUST only be served from the UserInfo endpoint, since an
access token is always issued with the ID token.

r[oidc.provider.algorithms]
Signing keys MUST support `ES256` in addition to `EdDSA`, and `RS256`, which
OpenID Connect requires providers to offer, when an RSA key of at least 2048
bits is configured. Discovery MUST list only the algorithms whose keys are
configured, and a client MUST NOT be registered for one that isn't. JWKS
MUST publish each key's `alg`, and ID tokens MUST be signed with the
algorithm the client is registered for.

r[oidc.provider.published-keys]
ID-token keys MUST rotate as `token.keys.rotation-overlap` requires: an
operator MUST be able to publish more ID-token public keys in JWKS without
signing with them, so the next key is published before it signs and the
previous one stays published until the ID tokens it signed have expired.

r[oidc.provider.tokens]
Access tokens issued through OIDC MUST be Konklav access tokens with the
client's audience, so relying systems verify them unchanged. OIDC refresh
tokens MUST be the session's refresh tokens, with the same rotation and
reuse detection.

r[oidc.provider.tenant]
A client MUST be able to target a tenant, either with a `tenant:<id>` scope
or through tenant selection in the login application. Tokens then carry the
tenant and membership as they do for direct logins. The client's session
MUST get the tenant the accepting session was in when it accepted the login
request, even if that session has moved to another tenant by the time the
code is exchanged, and the code MUST be refused if the subject may no longer
act in that tenant.

r[oidc.provider.claims]
`userinfo` and ID tokens MUST only contain claims Konklav holds (the
subject id, login identifiers with their verification state, and group
claims), those of a claims hook, and those passed from an identity
provider. A scope's claims MUST come from the credential signed in with
when it holds them, and otherwise from the subject's other active
credentials, preferring a verified email address. Konklav MUST NOT store
profile data to serve claims, beyond the session-scoped copies that
`federation.pass-claims` allows.

r[oidc.provider.claims-parameter]
The authorization endpoint MUST accept the `claims` request parameter for
`userinfo` and `id_token`, and refuse one that isn't a JSON object of those
members as `invalid_request`. A requested claim MUST only be served when a
scope the client is registered for covers it; others MUST be ignored, and a
missing `essential` claim MUST NOT be an error. Claims requested for the ID
token MUST only be honoured for claims Konklav holds itself; a claims hook's
and passed claims MUST only be served from userinfo.

r[oidc.provider.claims-hook]
A claims hook, when configured, MUST only be called while serving userinfo
and the peer subjects endpoint, never while issuing tokens, and only when
the access token's granted scopes include a scope the hook serves.

r[oidc.provider.claims-hook.request]
The hook MUST be called with a `POST` whose body is a JWT signed with the
ID-token key, with `typ` `konklav-claims-request+jwt`, the hook's URL as
`aud`, an expiry of at most a minute, and the subject, client, tenant and
membership, the granted scopes the hook serves, and the claims asked for:
those scopes' claims and single claims requested with the `claims`
parameter.

r[oidc.provider.claims-hook.scopes]
Only the claims configured for the granted scopes MUST be passed on from
the hook's answer. Claims Konklav serves itself, and the protocol claims,
MUST NOT be taken from it. A `404` MUST mean the hook has no claims for the
subject.

r[oidc.provider.claims-hook.failure]
When the hook fails, times out or answers badly, userinfo MUST either be
served without the hook's claims or refused with `503`, as configured.

r[oidc.provider.claims-hook.cache]
What the hook returns MUST NOT be stored in the database. It MAY be cached
in memory, by subject, client, tenant, membership and scopes, for at most the
configured time to live, shortened by the answer's `Cache-Control`
(`max-age`, or `no-store` to skip caching). The cache MUST hold a bounded
number of entries.

r[oidc.provider.groups]
A client MAY receive a `groups` claim listing the subject's global roles
that the client's registration allows it to see, and no others.

r[oidc.provider.client-credentials]
Service principals MUST be able to obtain access tokens with the client
credentials grant, authenticating with a client secret or `private_key_jwt`.

r[oidc.provider.client-assertion.replay]
A `private_key_jwt` client assertion MUST carry a `jti`, and each one MUST
authenticate its client at most once for as long as the assertion is
accepted, the clock-skew allowance after its `exp` included.

r[oidc.provider.revocation]
Clients MUST be able to revoke a refresh or access token they were issued
(RFC 7009), which MUST end the session behind it. Revoking an unknown token
MUST succeed without effect.

r[oidc.provider.dpop.token]
A grant at the token endpoint that comes with a valid DPoP proof MUST
start a bound session for the proof's key and answer with `token_type`
`DPoP`. A grant without a proof MUST start an unbound session and answer
with `token_type` `Bearer`. The refresh grant continues the session it
refreshes, bound or not, and never starts one.

r[oidc.provider.dpop.required]
An OIDC client MUST be registrable as requiring DPoP. The token endpoint
MUST refuse that client's grants without a valid DPoP proof.

r[oidc.provider.dpop.policy]
The OpenID provider MUST be configurable to require DPoP of no client (the
default), of every public client, or of every client. The token endpoint
MUST refuse a grant without a valid DPoP proof when either this setting or
the client's registration requires one.

r[oidc.provider.dpop.code-binding]
An authorization request MAY carry `dpop_jkt`. The authorization code MUST
then be bound to that key thumbprint, and exchanged only with a DPoP proof
made with that key.

r[oidc.provider.dpop.htu]
Konklav MUST compare a DPoP proof's `htu` with the endpoint URL its
discovery document publishes, never with the request's `Host` or forwarded
headers.

r[oidc.provider.dpop.errors]
A token request refused for its DPoP proof MUST be answered with 400 and
`invalid_dpop_proof`. The UserInfo endpoint MUST answer a sender-constrained
token without a valid proof with 401 and a
`WWW-Authenticate: DPoP error="invalid_dpop_proof"` challenge that lists the
supported algorithms in `algs`.

r[oidc.provider.dpop.discovery]
Discovery MUST list `dpop_signing_alg_values_supported`.

r[oidc.provider.logout]
Konklav MUST support RP-initiated logout, and MUST send back-channel logout
tokens to clients that registered a back-channel URI whenever a session
they received tokens for ends.

r[oidc.provider.logout.destinations]
Logout tokens MUST only be sent to public addresses, unless the OpenID
provider is configured to allow private ones: a back-channel logout URI
whose host is, or resolves to, a loopback, private, link-local or otherwise
non-public address MUST NOT be connected to, and MUST be refused when
written if its host already shows it. Konklav MUST connect to the addresses
it checked, so a name can't resolve differently between the check and the
request.

## Federation between instances

r[federation.peer.standard]
Federation between Konklav instances MUST work with only the rules above,
so an upstream instance can be replaced by another OpenID provider.
Peer-only capabilities MUST be optional.

r[federation.peer.feed]
An upstream Konklav MUST offer each OIDC client a view of its change feed
limited to subjects that have had a session for that client, and the
current claims and state of such a subject. Only confidential clients,
authenticated with a secret or a signed assertion, MAY read this view;
public clients MUST be refused. A downstream instance MAY
follow it. When it does, it MUST revoke the sessions of subjects the
upstream disables, and MUST re-evaluate managed grants when a subject's
claims change, within its polling interval.

r[federation.peer.pinning]
A downstream instance MUST be able to pin the upstream's signing keys
instead of discovering them.

## Outbound requests

r[federation.outbound.redirects]
Konklav MUST NOT follow redirects on the requests it sends to identity
providers, upstream instances, the claims hook and back-channel logout URIs.
A redirect MUST count as a failed request, so client secrets, access tokens,
signed claims requests and logout tokens only go to the URL that was
configured, discovered or registered.

r[federation.outbound.size]
Konklav MUST give up on each of those requests after a bounded time, and
MUST read at most 1 MiB of an answer. A longer answer MUST count as a failed
request.

## Break-glass

r[federation.break-glass]
An instance MUST support local operator credentials that work while every
upstream is unavailable. Each use MUST append a `break_glass.used` event.

## Workload federation

r[federation.jwt-bearer]
The token endpoint MAY accept JWT bearer assertions (RFC 7523) from a
configured upstream. An accepted assertion MUST map, by upstream issuer and
`sub`, to a local service principal, and the issued token MUST be that
principal's.

r[federation.jwt-bearer.replay]
An assertion MUST carry a `jti`, and each one MUST be exchanged at most
once per upstream issuer for as long as the assertion is accepted, the
clock-skew allowance after its `exp` included. An assertion whose `exp` is
not a representable time MUST be refused.

## Audit

r[federation.audit]
Sessions created from federated credentials MUST record the provider and
the provider's subject, and actor chains MUST carry them, so actions trace
back to the upstream identity.
