# Authentication

Login, MFA, step-up, sessions, session flags, challenges and delivery.

## Login

r[authn.login.methods]
Konklav MUST support login with a password credential, with a phone
one-time code, with an email magic link, with a passkey, and with a
secret-key credential for service principals.

r[authn.login.offered]
The subject-facing surface MUST let anyone, without authenticating and
from any origin, read the interactive sign-in methods this instance
accepts, so a login application or relying system can offer exactly those:
password sign-in, passkey sign-in when passkeys are configured, and every
configured identity provider, in configuration order, with its id, display
name, kind and the URL that starts a sign-in through it. It MUST NOT show a
provider's client id, issuer, scopes, secrets or return URLs.

r[authn.login.staged]
Login MUST proceed through explicit stages, each issuing a token that is
valid only for the next step:
- *partial*: the first factor succeeded but MFA is still required
- *identity*: the subject is authenticated but no tenant is selected
- *tenant*: the session targets one membership in one tenant

r[authn.login.tenant-selection]
Moving from the identity stage to the tenant stage MUST require an active
membership of the subject in an active target tenant. The session MUST
record that membership.

r[authn.login.single-tenant-context]
A session MUST target at most one tenant at a time. Switching tenant MUST
bump the session version.

r[authn.login.rate-limit]
Login attempts MUST be rate-limited per credential and per login identifier,
over several windows (for example minutes, hours and days), and per client
address across identifiers, more loosely, so one source can't try many
identifiers. An attempt MUST
count toward the limit while it is being checked, so concurrent attempts
can't exceed it, and every check of a credential's secret MUST count,
including those made for step-up and password change and to redeem an
invite to an existing account (`authn.invite.emailed`), and every check of
a code sent for a phone-code login. An IPv6 client address MUST be counted
by its /64 prefix, and an IPv4-mapped IPv6 address as the IPv4 address it
maps, so one source can't spread its attempts over the addresses it holds.

r[authn.login.rate-limit.config]
The windows and counts of the login rate limits (`authn.login.rate-limit`,
`authn.mfa.attempts`, `authn.passkey.login-start-limit` and
`challenge.send-limit`) MUST be configurable, each defaulting to the values
in the reference documentation. Konklav MUST refuse to start with a limit
that has no window, a window shorter than a second or longer than 30 days,
or a count below one. Rows a limit counts MUST be kept for as long as its
longest window.

r[authn.login.hashing-bound]
Password and secret-key hashing MUST run with bounded concurrency, so a
burst of login attempts queues instead of exhausting CPU. The queue MUST
be bounded too: a request that finds no place in it MUST be refused at
once with a typed error, before it counts as a login attempt
(`authn.login.rate-limit`). A request on the subject-facing surface MUST
NOT hold a database connection while it waits for hashing or hashes, so
that queued logins can't keep connections from other requests.

r[authn.login.timing]
Failed and successful first-factor attempts MUST NOT be distinguishable by
response time beyond a configured jitter.

r[authn.pacing]
Endpoints whose response time could reveal whether a login identifier,
subject or credential exists (first-factor login, MFA completion, step-up,
starting and completing passwordless login and password reset, password
change, and invite redemption and preview) MUST NOT respond before a
configured floor plus or minus a random jitter, measured from the
request's arrival. The work and the wait MUST run concurrently, so the
floor adds no latency when the work takes longer.

## MFA and step-up

r[authn.mfa.factors]
Konklav MUST support TOTP and emailed one-time codes as MFA factors.

r[authn.mfa.secrets-encrypted]
TOTP secrets MUST be stored encrypted under keys from secret configuration,
with support for several active decryption keys so they can be rotated.

r[authn.mfa.partial-factors]
A partial session MUST be able to list its subject's active MFA factors, so
the client can offer one to complete login with. It MUST NOT see inactive
factors or enroll, activate or remove any, except as `authn.mfa.setup`
allows.

r[authn.mfa.setup]
A credential MAY await MFA setup: its subject has yet to set up the factors
it requires. A partial session started with such a credential MUST be able
to enroll a TOTP factor and to complete MFA with an inactive TOTP factor of
its subject, which a valid code then activates, so that a person can set up
their first factor while signing in. It MUST NOT be able to enroll an
email-code factor, which would let whoever knows the password have codes
sent to any address, nor remove a factor or do anything else a partial
session can't. Once a session of the credential completes MFA, the
credential MUST stop awaiting setup, so that afterwards its password alone
can't add factors. A partial session of a credential that doesn't await
setup MUST NOT enroll factors or complete MFA with an inactive one.

r[authn.mfa.setup.control]
An operator MUST be able to set how many MFA factors an active password
credential requires (`credential.mfa-requirement`) and whether it awaits
MFA setup (`authn.mfa.setup`), so that an account made without MFA can be
made to require it and its person can set it up when next signing in, or
one whose factors were lost can set up new ones. Changing it MUST NOT end
the credential's sessions. Doing so for a subject assigned a global role
naming a control-plane capability MUST require `konklav:control:all`
(`authz.control-plane.escalation`).

r[authn.mfa.attempts]
TOTP verification MUST be limited per factor over several windows, counting
every failed check, and MUST NOT accept the same time step twice, even for
concurrent requests.

r[authn.mfa.factor-codes]
An emailed MFA code MUST be checked against the newest code sent for that
factor, and sends to a factor's address MUST be limited per subject, so a
factor another subject registered for the same address can't block or use
up its codes.

r[authn.mfa.management]
Enrolling, activating or removing an MFA factor MUST require a full session
that authenticated recently, so a stolen access token can't add or strip
factors.

r[authn.mfa.factor-listing]
The control plane MUST show a subject's MFA factors with their kind,
whether they are active and, for email-code factors, their address. It
MUST NOT show a factor's seed or codes.

r[authn.credential.own-listing]
A subject in a full session MUST be able to list its own active
credentials with their kind, when each was created and how many MFA
factors signing in with it requires, and with the email
address or phone number a credential signs in with, or the identity
provider and email address of a federated one. It MUST NOT see a
credential's secret, hash, seed or provider subject.

r[authn.mfa.amr]
Every session MUST record the authentication methods used, as `amr`
values, together with the time of the last authentication. A method MUST use
its RFC 8176 value where one fits, and otherwise a Konklav-specific value
listed in the nomenclature.

r[authn.step-up.demand]
When an operation requires authentication methods or recency that the
session lacks, the decision MUST be a step-up demand carrying the
requirement, not a plain denial.

r[authn.step-up.in-session]
Completing step-up MUST update the existing session's `amr` and
authentication time and bump its version. It MUST NOT create a new session.

## Passkeys

r[authn.passkey.registration]
A human subject MUST be able to register a passkey only from a full session
(identity or tenant stage) that authenticated recently. The
ceremony's challenge MUST be single-use, bound to that session, and expire.
Passkeys MUST NOT be created any other way.

r[authn.passkey.session-flags]
A passkey registered from a session that carries restrictive flags MUST
carry those flags as its credential's session flags
(`session.flags.credential`), whether the session got them from its
credential or from its login request, so that registering a passkey can't
be used to shed a restriction. An operator can change them afterwards, as
for any credential.

r[authn.passkey.discoverable]
Passkey login MUST NOT require a login identifier. Konklav MUST find the
credential by the credential ID the authenticator returns, and MUST refuse
the assertion unless its user handle names the credential's subject.

r[authn.passkey.login-start-limit]
Starting a passkey login stores a ceremony for a caller that has proven
nothing, so starts MUST be limited per client address, keyed as
`authn.login.rate-limit` keys addresses, over several windows. A start
beyond the limit MUST be refused as rate-limited.

r[authn.passkey.origin]
Registrations and assertions MUST be refused unless the client data's origin
is a configured passkey origin and the authenticator data's RP ID hash
matches the configured relying party ID.

r[authn.passkey.user-verification]
Registrations and assertions MUST be refused unless the authenticator
reports user verification.

r[authn.passkey.counter]
When the stored or the presented signature counter is non-zero, an assertion
whose counter does not exceed the stored one MUST be refused. A successful
assertion MUST persist the updated counter.

r[authn.passkey.amr]
A passkey login or step-up MUST record the methods `swk` and `mfa`, since
user verification adds a second factor to possession of the key.

r[authn.passkey.management]
A subject MUST be able to list and revoke its own passkeys from a full
session. Revoking MUST require a session that authenticated recently.

## Sessions

r[session.server-side]
Every issued access or refresh token MUST belong to a server-side session
record.

r[session.version]
Every change to a session's security context (refresh, tenant switch, flag
change, step-up, revocation) MUST increase its version. Access tokens carry
the version they were issued at, and relying systems MUST reject versions
lower than the session's current version.

r[session.expiry]
Sessions MUST have an absolute expiry. Refreshing MUST NOT extend a session
beyond it.

r[session.refresh.rotation]
Every refresh MUST rotate the refresh token. Presenting a refresh token that
was already rotated MUST revoke the session (reuse detection).

r[session.refresh.recompute]
Refreshing MUST re-read the session's membership, subject state, facts and
flags, so that a refreshed token reflects current state.

r[session.revocation.targets]
Sessions MUST be revocable by session, subject, credential, membership and
tenant, optionally keeping one named session.

r[session.revocation.event]
Every session change MUST emit a `session.changed` event carrying the
session id, its new version and whether it is revoked.

r[session.sign-out-others]
A subject MUST be able to end its other sessions only from a full session,
not a partial one that has proven a single factor.

r[session.history]
Session records MUST remain queryable after revocation or expiry, for audit,
for a configured retention period.

r[session.admin]
The control plane MUST allow operators to list, inspect and revoke sessions,
with filters for subject, credential, membership and tenant.

## Session flags

r[session.flags.catalog]
Session flags MUST be declared in the action catalog as either restrictive
or assertive. Konklav MUST NOT interpret flag names.

r[session.flags.origin]
Flags MUST be set only by the flow that creates or steps up a session,
according to catalog or credential configuration, or by an explicit login
request that the catalog allows. Only restrictive flags may be requestable
at login. Relying systems MUST NOT add flags to an existing session.

r[session.flags.credential]
A credential MAY carry restrictive session flags. Every session started
with it MUST carry them, together with any the login request asked for.

r[session.flags.restrictive]
A decision for a session carrying a restrictive flag MUST deny unless the
operation explicitly admits that flag.

r[session.flags.assertive]
An operation MAY require assertive flags. A decision for a session missing a
required assertive flag MUST deny.

### Confinements

r[session.flags.confine]
The catalog MAY give a restrictive flag a confinement: a conjunction of
fact predicates on tenant facts, each naming one fact and a non-empty list
of values it may have. A tenant matches the confinement when, for every
predicate, the tenant has the fact and its value equals one of the listed
values. Konklav MUST NOT offer a more expressive form: no other operators,
no disjunction across facts and no reference to the operation or the
subject.

r[session.flags.confine.facts]
A catalog document MUST be rejected when a confinement is given to an
assertive flag, is empty, or has a predicate that names a fact that isn't a
declared, portable tenant fact of type string, integer or boolean, lists no
values, or lists a value that isn't of the fact's type.

r[session.flags.confine.tenant]
A confined session MUST NOT be moved into a tenant that doesn't match each
of its flags' confinements, and Konklav MUST NOT issue a tenant token for
it while its tenant doesn't match, however the token is asked for
(selecting a tenant, refreshing, or an OpenID Connect token request).

r[session.flags.confine.decision]
A decision for a token of a confined session MUST deny when the token
targets no tenant, or when the tenant's current facts don't match one of
its flags' confinements, whatever the operation admits or requires. The
deny MUST name the flag. Global actions MUST NOT lift it: a confined
session holds its global actions only while it acts in a matching tenant.

r[session.flags.confine.invalidate]
Changing a tenant's facts MUST emit an `entitlements.changed` event for all
subjects in that tenant, so that a relying core refetches the facts its
cached entitlement sets carry (`authz.compile.tenant-facts`).

## Browser sessions

r[session.browser.cookie]
For browser clients, the refresh token MUST be delivered only as an
`HttpOnly`, `Secure`, `SameSite=Strict` cookie, and access tokens MUST be
returned in the response body. Every cookie Konklav sets MUST carry the
`__Host-` prefix (and so `Path=/` and no `Domain`), so that no other host,
including a sibling subdomain, and no plain-HTTP response can set or
replace it. Only a deployment that turns secure cookies off for local
development MAY use unprefixed names.

r[session.browser.csrf]
Cookie-authenticated endpoints MUST check the request `Origin` against a
configured allow-list and MUST require a custom request header.

r[session.browser.mfa]
When MFA completes a browser session's login, the refresh cookie MUST be
delivered in that response, after the same `Origin` and header checks as
the login itself.

r[authn.login.session-request]
A password, email-link, phone-code or invite login MUST accept the same
two session inputs: `client`, `native` (the default) or `browser`, and the
restrictive `flags` the login asks for (`r[session.flags.origin]`), checked
against the catalog as for any login. A browser login MUST pass the checks
of `r[session.browser.csrf]` before the login verifies or consumes its
password, code, link or invite, and MUST then get its refresh token only as
the cookie (`r[session.browser.cookie]`), or once MFA completes
(`r[session.browser.mfa]`). An email-link login MUST take both inputs when
the link is redeemed, not when it is asked for: the link can be opened in
another browser or app than the one that asked.

r[session.dpop.bind]
A request that starts a session (a password, secret-key, passkey, email-link
or one-time-code login, or redeeming an invite) MAY carry a DPoP proof for
its own URL, and the session MUST then be bound to the proof's key. A
federated sign-in starts with a browser navigation, which can't carry the
header, so it MAY name the key with `dpop_jkt` instead, and the session the
callback starts MUST be bound to that key. A session started from another,
by impersonation, MUST keep its parent's binding.

r[session.dpop.required]
A deployment MUST be able to require that browser sessions are bound. A
browser login, or federated sign-in, without a DPoP proof or `dpop_jkt` is
then refused.

r[session.dpop.surfaces]
Every surface, on whichever listener it is served, MUST accept Konklav's own
sender-constrained access tokens under the `DPoP` scheme with a valid proof,
and refuse them under `Bearer` (`r[token.dpop.scheme]`). A proof's `htu`
MUST be one of the configured base URLs at which clients address Konklav,
followed by the request's path, so a reverse proxy that mounts a surface
under a prefix can be described. Unless configured, the base URLs MUST be
the issuer and each allowed browser origin, with and without the
console's `/control` prefix; a surface addressed at another URL, such as
the relying surface on its own port, needs its base URL configured.

r[session.dpop.fail-closed]
Authenticating a request by its access token MUST refuse a
sender-constrained token whose DPoP proof was not verified for that
request, whatever the listener's routing, so that leaving the proof check
out of a route can't turn the token into a bearer token.

r[session.dpop.control-required]
A deployment MUST be able to require that the control-plane surface is used
only with sender-constrained access tokens. It MUST then refuse any other
access token with 401 and a `DPoP` challenge, whatever session it belongs
to; the bootstrap token MUST still be accepted. It MUST be off unless
configured.

r[session.client-kind]
Whether a login returns cookies or body tokens MUST be decided by the
endpoint or an explicit request parameter, never by inspecting user-agent
headers.

## Native login hand-off

A native app on the subject's computer, such as the operator CLI, signs in
through a login application in the browser, and gets a session of Konklav's
own through a loopback redirect.

r[session.login-requests.paths]
Login applications MUST read, accept and refuse login requests, whether an
OIDC client or a native app started them, at `/v1/login-requests/{id}`,
`/v1/login-requests/{id}/accept` and `/v1/login-requests/{id}/reject`. The
paths under `/v1/oauth2/login-requests/` MUST keep working as aliases until
the next major version. A login request MUST say which kind of requester
started it.

r[session.native-handoff.disabled]
The native login hand-off MUST be off unless configured. Turning it on MUST
require a login URL, and MUST NOT require the OpenID provider.

r[session.native-handoff.redirect]
A native login hand-off MUST name a redirect URI that is `http` on the
loopback IP literal `127.0.0.1` or `[::1]`, with any port and the path
`/callback`, and nothing else: not `localhost`, another host, a query, a
fragment, or a private-use scheme. A request whose redirect URI fails these
checks MUST be answered with a human-readable page, never a redirect.

r[session.native-handoff.pkce]
A native login hand-off MUST carry a PKCE `S256` code challenge, and the
code exchange MUST present its verifier.

r[session.native-handoff.dpop]
A native login hand-off MUST name a DPoP key with `dpop_jkt`, and the code
exchange MUST carry a DPoP proof made with that key for the exchange's own
URL. Without both it MUST be refused.

r[session.native-handoff.confirm]
A login application MUST ask the subject to confirm, naming the requesting
app, before it accepts a native login hand-off, even when the subject is
already signed in.

r[session.native-handoff.code]
Konklav MUST issue a native login hand-off's code only to the browser that
both started the request and received its acceptance, and send it only to
the request's redirect URI with the request's `state` and `iss`. The code
MUST be single-use, short-lived and bound to the redirect URI, the code
challenge, the DPoP key and the accepting session. Presenting it again MUST
fail and revoke the session it was exchanged for.

r[session.native-handoff.session]
Exchanging the code MUST start a new session bound to the request's DPoP
key, with Konklav's own audience, the accepting session's subject,
credential, authentication methods, `auth_time` and tenant, and its refresh
token in the response body as for a native login. Ending the accepting
session MUST NOT end it.

r[session.native-handoff.lifetime]
A native session's absolute lifetime MUST be the native hand-off's
configured lifetime, 12 hours unless configured, and never longer than the
instance's session lifetime or the cap of the identity provider the
accepting session signed in through.

## Challenges and delivery

r[challenge.single-use]
Challenges (one-time codes, magic-link tokens, invite tokens, reset tokens)
MUST be single-use, short-lived, and stored only as hashes.

r[challenge.attempts]
Code challenges MUST limit verification attempts and invalidate the code
when the limit is reached.

r[challenge.send-limit]
Sending challenges MUST be limited per recipient and purpose over several
windows, including a daily one, so that the codes a recipient can be sent
in a day allow only a bounded number of guesses. Where a request names a
login identifier without authenticating, a send refused by the limit MUST
be answered like one that went out, so the limit doesn't reveal which
identifiers exist.

r[challenge.delivery.event]
Konklav MUST NOT send messages. To deliver a challenge it MUST emit a
`delivery.requested` event with the channel, recipient, purpose, challenge
material and the subject, if any.

r[challenge.delivery.no-replay]
Delivery-request events MUST be readable only by consumers authorized for
delivery, and their challenge material MUST expire with the challenge.

## Invites, reset and impersonation

r[authn.invite.redeem]
Redeeming an invite MUST link a credential to a new or existing subject and
MUST activate any membership the invite targets.

r[authn.invite.active-subject]
Redeeming an invite for an existing subject MUST fail, as a login by that
subject would, unless the subject is active. A refused redemption MUST
leave the invite pending and MUST NOT activate its membership or assign
its roles.

r[authn.invite.membership-id]
An invite to a tenant MAY name the id of the membership its redemption
creates. Redemption by a subject that already has a different active
membership in that tenant MUST fail with a typed conflict.

r[authn.invite.revoke]
An operator, or a tenant's member as `authn.invite.tenant` allows, MUST be
able to revoke an invite that hasn't been redeemed.
Redeeming a revoked invite MUST fail exactly as redeeming an expired one
does. Revoking an invite again MUST change nothing, and revoking a redeemed
invite MUST fail with a typed conflict.

### Emailed and link-only invites

An invite is either *emailed*, to an address Konklav asks to have the token
delivered to, or *link-only*, with no address: the relying system shares
the link itself, for example by copy-paste or as a QR code.

r[authn.invite.emailed]
An emailed invite's token MUST only be delivered (`challenge.delivery.event`)
and MUST NOT be returned, not even when it is created. Holding the token is
what proves the address: redeeming it links a password credential for the
address to a new subject, or proves the existing one's password. A token
returned to the relying system for a "copy link" would let whoever got the
link create an account for an address nobody proved; a relying system that
wants a link to share creates a link-only invite instead.

r[authn.invite.link-only]
Creating an invite without an address MUST deliver nothing and MUST return
the invite's token in the response that creates it, once, as a new secret
key's secrets are (`platform.idempotency.client-ids`). Konklav keeps only
its hash. An identical repeat of a pending link-only invite MUST show a new
token and stop accepting the first; a repeat of one that is no longer
pending MUST show none.

r[authn.invite.bearer]
A link-only invite MUST be redeemable by whoever holds its token: there is
no address to match, so the link is a bearer link, and the relying system
decides who it shares it with. It MUST be redeemable either
- by a signed-in subject, with a full session (identity or tenant stage)
  of a human subject that isn't impersonated, whatever method it signed in
  or signed up with: the session's subject redeems it, and no session is
  started or changed, so a session that should carry restrictive flags
  asks for them when it signs in (`session.flags.origin`); or
- without a session, with the login identifier and password of an existing
  password credential, checked exactly as a password login checks them
  (`authn.login.rate-limit`, `authn.login.timing`,
  `platform.error.no-enumeration`, `credential.mfa-requirement`), which
  then starts a session as the password login would, with the `client` and
  `flags` of `authn.login.session-request` (but see
  `authn.invite.mfa-first`).

r[authn.invite.mfa-first]
When the password credential that redeems a link-only invite requires MFA
(`credential.mfa-requirement`), the redemption MUST start the partial
session a password login would and nothing more: it MUST NOT consume the
invite, activate its membership or assign its roles, since the password
alone would otherwise let whoever knows it attach the subject to a tenant.
The subject redeems the invite signed in, once MFA has made the session
full.

Redeeming a link-only invite MUST NOT create a subject or credential,
unless the invite was made to let a newcomer sign up
(`authn.invite.sign-up`): no address was proved, and the holder of a bearer
link could claim anyone's. Otherwise someone without an account signs up
first, through the relying system, and then redeems the invite signed in. An emailed invite MUST be redeemed only
as `authn.invite.redeem` describes, never by a signed-in subject or with a
login identifier.

r[authn.invite.sign-up]
A link-only invite made to let a newcomer sign up MUST be redeemable
without a session with a login identifier, a password and `sign_up`.
Konklav MUST then create a human subject and a password credential with
that identifier and password, of at least 8 characters as an emailed
invite's new password is, redeem the invite for the new subject as
`authn.invite.redeem` says, and start a session as a password login would,
with the `client` and `flags` of `authn.login.session-request`. The
identifier is not proved, as an operator-made password credential's isn't:
the relying system decides who it shares such a link with. When the
identifier already belongs to a password credential, redeeming MUST fail
as a typed conflict and leave the invite pending. An invite not made so
MUST refuse `sign_up` as an invalid request.

r[authn.invite.sign-up-mfa]
An invite that lets a newcomer sign up MAY say how many MFA factors the
password credential it creates requires (`credential.mfa-requirement`);
none unless it says so. Any other invite MUST refuse a number other than
none as an invalid request. Signing up with an invite that requires
factors MUST create the credential requiring them and awaiting MFA setup
(`authn.mfa.setup`), redeem the invite for the new subject as
`authn.invite.sign-up` says, and start only the partial session a password
login would: the new person sets up and proves their factors before their
first full session. The subject is new, so redeeming the invite at sign-up
attaches no one else's account (compare `authn.invite.mfa-first`).

r[authn.invite.global-roles]
An invite MAY name global roles (roles of the root tenant assigned to a subject, `authz.assignment.global`),
with or without a tenant, which redeeming it MUST assign to the redeeming
subject as global assignments, in the same transaction that consumes the
invite, so that one link gives a newcomer the access global roles carry,
such as the `groups` an OpenID provider's clients see. Creating such an
invite MUST check that each role exists, and MUST require
`konklav:control:all` for one whose policies, or whose template's, name a
`konklav:` action, as assigning it directly would
(`authz.control-plane.escalation`, `authz.tenant-capability`). An invite a
tenant's member makes (`authn.invite.tenant`) MUST NOT name global roles.
Listing and getting an invite MUST show them; its preview MUST NOT
(`authn.invite.preview`).

### Invites a tenant's members make

r[authn.invite.tenant]
On the subject-facing surface, a subject with a full session that isn't
impersonated and that holds `konklav:tenant:invite` tenant-wide in a tenant
(`authz.tenant-capability`) MUST be able to make, list and revoke invites
into that tenant, and MUST be refused for any other, and with a partial
session. Such an invite MUST be link-only (`authn.invite.link-only`), and
MAY name a membership id, facts, metadata, public metadata, an expiry and
whether it lets a newcomer sign up (`authn.invite.sign-up`), as an invite
made on the control plane does. Listing MUST show only the tenant's
link-only invites, never an emailed one's address. Revoking MUST behave as
`authn.invite.revoke`. A relying system offers this to its users by passing
their requests on, so Konklav checks the person who invites, not the
relying system.

r[authn.invite.tenant-roles]
An invite a tenant's member makes MUST name only roles of its tenant that
the inviter's active membership there is assigned tenant-wide, so no one
invites another into more than they hold, and none whose policies, or whose
template's, name a `konklav:` action, so the invites a tenant capability
makes can't hand that capability, or any other, on.

r[authn.invite.tenant-roles-listed]
A member who may make invites into a tenant (`authn.invite.tenant`) MUST be
able to list, by key, the roles an invite of theirs may give there
(`authn.invite.tenant-roles`), so a relying system can offer them to
choose from; anyone else MUST be refused as making an invite would be.

r[authn.invite.inviter]
Every invite MUST record who made it: the subject whose session made it on
the subject-facing surface, or the operator who made it on the control
plane, none for the bootstrap token. Listing and getting an invite MUST
show it. An idempotent repeat by someone else MUST keep the first inviter.

r[authn.invite.list-filters]
The control plane's invite listing MUST also filter by state (pending,
redeemed, revoked or expired, as getting an invite reports it) and by the
invited email address, compared as it was normalized when the invite was
made, alone or together with its other filters.

r[authn.invite.token-limits]
Every check of an invite token, to redeem or to preview it, MUST count as
an attempt from the client's address, failed until the token proves valid,
toward the per-address limits of `authn.login.rate-limit`, so one source
can't try many tokens. An attempt MUST count while it is being checked, so
concurrent checks can't exceed the limit. Konklav MUST NOT limit checks per
invite, which would let anyone who knows an invite's id lock it out.
Redeeming and previewing invites MUST be paced (`authn.pacing`).

r[authn.invite.preview]
The subject-facing surface MUST let anyone holding an invite token, signed
in or not, preview the invite before redeeming it, so that a login
application can show what it is for. A pending or redeemed invite's
preview MUST give its state, its expiry, whether it is link-only, whether
it lets a newcomer sign up (`authn.invite.sign-up`), and its public
metadata (`metadata.public`), and nothing else: not its address,
tenant, roles, membership or metadata. An unknown, expired, used-up or
revoked token MUST fail exactly as redeeming it fails, so a preview can't
tell a revoked invite from an expired or unknown one
(`authn.invite.revoke`). Previewing MUST NOT change the invite.

r[authn.invite.redeemed-event]
Redeeming an invite of either kind MUST emit `invite.redeemed`
(`metadata.invites`), with the subject that redeemed it.

r[authn.reset-password]
Password reset MUST go through a challenge, and completing it MUST revoke
the subject's other sessions.

r[authn.reset-password.token-first]
Completing a password reset MUST check that its token names a usable
challenge before hashing the new password, so requests without one can't
occupy password hashing (`authn.login.hashing-bound`). The token MUST
still be consumed together with the password change.

r[authn.password.restrictions-kept]
A password that replaces another, set by its subject through password reset
or password change or by an operator through the control plane, MUST keep
the restrictions of the credential it replaces: its session
flags (`session.flags.credential`), its MFA requirement and whether it is
a break-glass credential (`federation.break-glass`).

r[authn.impersonation.actor-chain]
Impersonation MUST require an explicit grant (a control-plane capability or
an assumption grant). It MUST create a session for the target subject whose
tokens carry the impersonating subject in the actor chain.

r[authn.impersonation.flags]
An impersonation session MUST carry the session flags of the session that
started it, so the impersonating subject's restrictions, and their
confinements (`session.flags.confine.tenant`), hold for what it does as
the target.

r[authn.impersonation.time-bounded]
Impersonation and assumption sessions MUST be time-bounded and auditable,
and MUST be revoked when the impersonating subject's session is revoked.

r[authn.impersonation.limits]
An impersonation session MUST NOT be accepted on the control-plane surface,
MUST NOT start another impersonation, and MUST NOT enroll, activate, change
or remove the target's credentials, MFA factors or passkeys, or end the
target's other sessions. Listing the caller's own control-plane capabilities
MUST report none for it.
