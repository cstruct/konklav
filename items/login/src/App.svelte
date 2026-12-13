<script lang="ts">
  // The login page. Konklav sends the browser here with
  // `?login_request=<id>` when an OIDC client or a native app on this
  // computer starts a sign-in; opened without one, it shows who is signed
  // in, and lets them change their password, set up an authenticator app
  // and sign out everywhere else. It also handles two
  // links, with their tokens in the fragment: `#reset=<token>` sets a new
  // password, and `#invite=<token>` redeems an invite.
  //
  // Nothing secret goes to web storage: the refresh token is Konklav's
  // HttpOnly cookie, the access token lives in `konklav` only, and the DPoP
  // key is a non-extractable CryptoKey (see lib/dpop.ts).

  import { onMount } from "svelte";

  import Account from "./Account.svelte";
  import ChangePassword from "./ChangePassword.svelte";
  import Confirm from "./Confirm.svelte";
  import InviteConfirm from "./InviteConfirm.svelte";
  import Mfa from "./Mfa.svelte";
  import NewPassword from "./NewPassword.svelte";
  import RateLimit from "./RateLimit.svelte";
  import RequestAccess from "./RequestAccess.svelte";
  import ResetStart from "./ResetStart.svelte";
  import SignIn from "./SignIn.svelte";
  import Totp from "./Totp.svelte";
  import { changePassword, signOutOthers } from "./lib/account";
  import { Konklav, KonklavError, apiBase, claimsOf, type Tokens } from "./lib/api";
  import { offerPasskeys } from "./lib/autofill";
  import { thumbprint } from "./lib/dpop";
  import {
    NoAccess,
    accessRequestPath,
    afterNoAccess,
    afterRefusedAccept,
    errorText,
    federationError,
    inviteError,
    inviteStep,
    needsConfirmation,
    passwordChangeError,
    resetError,
    shouldRestore,
    signInError,
    start,
    tenantToEnter,
    type AccessRequest,
    type InvitePreview,
    type InviteStep,
    type Start,
  } from "./lib/flow";
  import { linkFrom, recallInvite, rememberInvite, withoutFragment } from "./lib/links";
  import {
    path,
    recallAfterReturn,
    rememberForReturn,
    requestId,
    requester,
    type LoginRequest,
  } from "./lib/login-request";
  import { DEFAULTS, load, type IdentityProvider, type Settings } from "./lib/settings";
  import {
    autofillSupported,
    getAssertion,
    supported as passkeysSupported,
    type RequestOptionsJson,
  } from "./lib/webauthn";

  type View =
    | { kind: "loading" }
    | { kind: "message"; text: string; retry?: boolean }
    | { kind: "sign-in"; message?: string; notice?: string }
    | { kind: "mfa" }
    | { kind: "account"; notice?: string; message?: string }
    | { kind: "change-password"; message?: string }
    | { kind: "totp" }
    | { kind: "reset-start"; sent: boolean; message?: string }
    | { kind: "reset"; message?: string }
    | { kind: "invite"; step: Exclude<InviteStep, { kind: "sign-in" }>; message?: string }
    | { kind: "sign-up"; message?: string }
    | { kind: "confirm" }
    | { kind: "no-access"; tenant: string; access: AccessRequest | null; message?: string }
    | { kind: "leaving" };

  const page = new URL(location.href);
  const konklav = new Konklav(apiBase(page));

  let settings: Settings = $state(DEFAULTS);
  let view: View = $state({ kind: "loading" });
  let busy = $state(false);
  let request: LoginRequest | null = $state(null);
  let id: string | null = null;
  /** Whether the person agreed to a native app's request. */
  let confirmed = false;
  /** A password reset link's token, from `#reset=`. */
  let resetToken: string | null = null;
  /** An invite link's token, from `#invite=`, until the invite is redeemed. */
  let inviteToken: string | null = $state(null);
  /** Whether the invite lets a newcomer sign up. */
  let inviteSignUp = $state(false);
  /** Whether signing in already redeemed the invite, before MFA. */
  let inviteRedeemed = false;

  const message = errorText;

  function leave(url: string) {
    view = { kind: "leaving" };
    location.replace(url);
  }

  async function reject(error: string) {
    if (!id) return;
    const { redirect_to } = await konklav.call<{ redirect_to: string }>("POST", `${path(id)}/reject`, { error });
    leave(redirect_to);
  }

  /** Enters the tenant the request names, then accepts the request with this session. */
  async function accept() {
    if (!id || !request) {
      view = { kind: "account" };
      return;
    }
    if (needsConfirmation(request, confirmed)) {
      view = { kind: "confirm" };
      return;
    }
    const tenant = tenantToEnter(request, claimsOf(konklav.accessToken ?? "").tid);
    if (tenant) {
      try {
        await konklav.tokens("POST", "/login/tenant", { tenant });
      } catch (error) {
        // Not a member, or the tenant isn't active.
        if (error instanceof KonklavError && error.code === "FORBIDDEN")
          throw new NoAccess(tenant, "This account doesn't have access to what you're signing in to.");
        throw error;
      }
    }
    const { redirect_to } = await konklav.call<{ redirect_to: string }>("POST", `${path(id)}/accept`);
    leave(redirect_to);
  }

  async function follow(step: Start, reason?: string): Promise<void> {
    switch (step.kind) {
      case "expired":
        view = {
          kind: "message",
          text: "This sign-in has expired or was already used. Go back to the application and start again.",
        };
        return;
      case "reject":
        return reject(step.error);
      case "accept":
        try {
          return await accept();
        } catch (error) {
          if (error instanceof NoAccess) return noAccess(error);
          // Such as a sign-in too old for the request's max_age.
          konklav.accessToken = null;
          return follow(afterRefusedAccept(request!), message(error));
        }
      case "sign-in":
        view = { kind: "sign-in", message: reason };
        return;
      case "account":
        view = { kind: "account" };
        return;
    }
  }

  /**
   * Signed in with a full session: redeems the invite a link named, unless
   * signing in redeemed it already, then on to the client, if any.
   */
  async function proceed() {
    if (!inviteToken) return accept();
    if (!inviteRedeemed) await konklav.call("POST", "/invites/redeem", { token: inviteToken });
    inviteToken = null;
    inviteRedeemed = false;
    if (id && request) return accept();
    view = { kind: "account", notice: "You've accepted the invite." };
  }

  /** After a credential succeeded: MFA if it needs more, else on to the client. */
  async function signedIn(tokens: Tokens) {
    if (tokens.token_kind === "partial") {
      view = { kind: "mfa" };
      return;
    }
    try {
      await proceed();
    } catch (error) {
      if (error instanceof NoAccess) return noAccess(error);
      if (inviteToken) {
        const code = error instanceof KonklavError ? error.code : undefined;
        view = { kind: "invite", step: { kind: "confirm" }, message: inviteError(code, false, message(error)) };
        return;
      }
      view = { kind: "sign-in", message: message(error) };
    }
  }

  /** Shows the invite a link named, as it can be redeemed. */
  async function showInvite(signedIn: boolean) {
    let preview: InvitePreview | null = null;
    try {
      preview = await konklav.call<InvitePreview>("POST", "/invites/preview", { token: inviteToken });
    } catch {
      // Unknown, expired, revoked or used up, which the page doesn't tell apart.
    }
    const step = inviteStep(preview, signedIn);
    if (step.kind === "sign-in") {
      inviteSignUp = step.signUp;
      view = { kind: "sign-in" };
    } else {
      if (step.kind === "unusable") inviteToken = null;
      view = { kind: "invite", step };
    }
  }

  /**
   * The person signed in may not enter the tenant the request names: offer
   * to request access, showing the latest request they made for it.
   */
  async function noAccess(refusal: NoAccess, note?: string): Promise<void> {
    const next = afterNoAccess(request!, settings.access_requests);
    if (next.kind !== "ask") {
      konklav.accessToken = null;
      return follow(next, refusal.message);
    }
    let access: AccessRequest | null = null;
    try {
      access = await konklav.call<AccessRequest>("GET", accessRequestPath(refusal.tenant));
    } catch (error) {
      if (!(error instanceof KonklavError && error.code === "NOT_FOUND")) {
        // This tenant takes no requests.
        konklav.accessToken = null;
        return follow({ kind: "sign-in" }, refusal.message);
      }
    }
    view = { kind: "no-access", tenant: refusal.tenant, access, message: note };
  }

  async function onAccess(work: (tenant: string) => Promise<void>) {
    if (view.kind !== "no-access") return;
    const tenant = view.tenant;
    busy = true;
    try {
      await work(tenant);
    } catch (error) {
      if (error instanceof NoAccess) await noAccess(error, "Your request hasn't been approved yet.");
      else if (view.kind === "no-access") view = { ...view, message: message(error) };
    } finally {
      busy = false;
    }
  }

  const askAccess = () =>
    onAccess(async (tenant) => {
      const access = await konklav.call<AccessRequest>("POST", accessRequestPath(tenant));
      view = { kind: "no-access", tenant, access };
    });

  const withdrawAccess = () =>
    onAccess(async (tenant) => {
      const access = await konklav.call<AccessRequest>("DELETE", accessRequestPath(tenant));
      view = { kind: "no-access", tenant, access };
    });

  const checkAccess = () => onAccess(() => accept());

  async function attempt(work: () => Promise<void>) {
    busy = true;
    try {
      await work();
    } catch (error) {
      const code = error instanceof KonklavError ? error.code : undefined;
      const text = inviteToken ? inviteError(code, false, message(error)) : signInError(code, message(error));
      view = { kind: "sign-in", message: text };
    } finally {
      busy = false;
    }
  }

  const password = (identifier: string, secret: string) =>
    attempt(async () => {
      if (inviteToken) {
        // Signing in with the invite redeems it, unless the account requires
        // MFA: then it is redeemed once MFA is done.
        const tokens = await konklav.tokens("POST", "/invites/redeem", {
          token: inviteToken,
          identifier,
          password: secret,
          client: "browser",
        });
        inviteRedeemed = tokens.token_kind !== "partial";
        return signedIn(tokens);
      }
      const tokens = await konklav.tokens("POST", "/login/password", {
        identifier,
        password: secret,
        // The refresh token comes back as an HttpOnly cookie, not in the body.
        client: "browser",
      });
      await signedIn(tokens);
    });

  const passkey = () =>
    attempt(async () => {
      const { ceremony, options } = await konklav.call<{ ceremony: string; options: RequestOptionsJson }>(
        "POST",
        "/login/passkey/options",
        {},
      );
      const credential = await getAssertion(options);
      if (!credential) return;
      const tokens = await konklav.tokens("POST", "/login/passkey", { ceremony, credential, client: "browser" });
      await signedIn(tokens);
    });

  /** A passkey sign-in, once the browser has a passkey's assertion. */
  const passkeySignIn = (ceremony: string, credential: Record<string, unknown>) =>
    attempt(async () => {
      const tokens = await konklav.tokens("POST", "/login/passkey", { ceremony, credential, client: "browser" });
      await signedIn(tokens);
    });

  /** Offers passkeys in the sign-in form's autofill until `signal` aborts. */
  async function autofill(signal: AbortSignal) {
    if (!(await autofillSupported()) || signal.aborted) return;
    try {
      await offerPasskeys(
        async (round) => {
          const { ceremony, options } = await konklav.call<{ ceremony: string; options: RequestOptionsJson }>(
            "POST",
            "/login/passkey/options",
            {},
          );
          if (round.aborted) return null;
          const credential = await getAssertion(options, { conditional: true, signal: round });
          return credential ? { ceremony, credential } : null;
        },
        ({ ceremony, credential }) => passkeySignIn(ceremony, credential),
        signal,
      );
    } catch {
      // Autofill is a convenience: the passkey button still works.
    }
  }

  const provider = (chosen: IdentityProvider) =>
    attempt(async () => {
      rememberForReturn(id);
      rememberInvite(inviteToken);
      const query = new URLSearchParams();
      if (settings.return_to) query.set("return_to", settings.return_to);
      // A navigation can't carry a proof, so the session is bound by thumbprint.
      const jkt = await thumbprint();
      if (jkt) query.set("dpop_jkt", jkt);
      leave(`${konklav.url(`/login/oidc/${encodeURIComponent(chosen.id)}/start`)}?${query}`);
    });

  const cancel = () => attempt(() => reject("access_denied"));

  async function allow() {
    confirmed = true;
    busy = true;
    try {
      await follow({ kind: "accept" });
    } finally {
      busy = false;
    }
  }

  async function signOut() {
    busy = true;
    try {
      await konklav.call("POST", "/sign-out");
    } catch {
      // Signed out already, or the session has ended.
    } finally {
      konklav.accessToken = null;
      busy = false;
    }
    if (inviteToken) await showInvite(false);
    else view = { kind: "sign-in" };
  }

  /** Runs `work`, showing what went wrong with `fail`. */
  async function busyWith(work: () => Promise<void>, fail: (code: string | undefined, text: string) => void) {
    busy = true;
    try {
      await work();
    } catch (error) {
      fail(error instanceof KonklavError ? error.code : undefined, message(error));
    } finally {
      busy = false;
    }
  }

  const sendReset = (identifier: string) =>
    busyWith(
      async () => {
        await konklav.call("POST", "/password-reset/start", { identifier });
        view = { kind: "reset-start", sent: true };
      },
      (code, text) => (view = { kind: "reset-start", sent: false, message: signInError(code, text) }),
    );

  const completeReset = (secret: string) =>
    busyWith(
      async () => {
        await konklav.call("POST", "/password-reset/complete", { token: resetToken, password: secret });
        resetToken = null;
        // The reset ended every session of the account.
        konklav.accessToken = null;
        view = { kind: "sign-in", notice: "Your password has been changed. Sign in with the new one." };
      },
      (code, text) => (view = { kind: "reset", message: resetError(code, text) }),
    );

  const changeOwnPassword = (current: string, secret: string) =>
    busyWith(
      async () => {
        const notice = await changePassword(konklav, current, secret);
        view = { kind: "account", notice };
      },
      (code, text) => (view = { kind: "change-password", message: passwordChangeError(code, text) }),
    );

  const endOtherSessions = () =>
    busyWith(
      async () => {
        const notice = await signOutOthers(konklav);
        view = { kind: "account", notice };
      },
      (_code, text) => (view = { kind: "account", message: text }),
    );

  /** An emailed invite, redeemed with the password of its address. */
  const redeemEmailed = (secret: string) =>
    busyWith(
      async () => {
        // Redeemed signed out: an emailed invite proves its address, not a session.
        konklav.accessToken = null;
        const tokens = await konklav.tokens("POST", "/invites/redeem", {
          token: inviteToken,
          password: secret,
          client: "browser",
        });
        inviteRedeemed = true;
        await signedIn(tokens);
      },
      (code, text) =>
        (view = { kind: "invite", step: { kind: "password" }, message: inviteError(code, false, text) }),
    );

  /** A newcomer signs up with an invite that lets them. */
  const signUp = (secret: string, identifier: string) =>
    busyWith(
      async () => {
        const tokens = await konklav.tokens("POST", "/invites/redeem", {
          token: inviteToken,
          identifier,
          password: secret,
          sign_up: true,
          client: "browser",
        });
        inviteRedeemed = true;
        await signedIn(tokens);
      },
      (code, text) => (view = { kind: "sign-up", message: inviteError(code, true, text) }),
    );

  const acceptInvite = () =>
    busyWith(
      () => proceed(),
      (code, text) => (view = { kind: "invite", step: { kind: "confirm" }, message: inviteError(code, false, text) }),
    );

  async function main() {
    const loading = load(page);
    // Read the link's token, then drop it from the address and history.
    const link = linkFrom(page.hash);
    if (page.hash) history.replaceState(null, "", withoutFragment(page));
    if (link?.kind === "reset") resetToken = link.token;
    if (link?.kind === "invite") inviteToken = link.token;
    const found = requestId(page.search);
    id = found.id;
    // Back from an identity provider: `?signed_in=…` or `?error=…` on the
    // provider's return URL, with the request recalled from this tab.
    const signedInParam = page.searchParams.get("signed_in");
    const providerError = page.searchParams.get("error");
    if (signedInParam !== null || providerError !== null) {
      id ??= recallAfterReturn();
      inviteToken ??= recallInvite();
      history.replaceState(null, "", `${page.pathname}${id ? `?login_request=${encodeURIComponent(id)}` : ""}`);
    }
    settings = await loading;
    document.title = settings.title;

    let expired = found.invalid;
    if (id) {
      try {
        request = await konklav.call<LoginRequest>("GET", path(id));
      } catch {
        expired = true;
      }
    }
    if (expired) return follow({ kind: "expired" });
    if (resetToken) {
      view = { kind: "reset" };
      return;
    }

    if (providerError !== null) {
      view = { kind: "sign-in", message: federationError(providerError) };
      return;
    }
    if (signedInParam === "mfa_required") {
      await konklav.tokens("POST", "/login/oidc/partial");
      view = { kind: "mfa" };
      return;
    }
    // A sign-in at the provider just now counts even with prompt=login,
    // which only rules out sessions from before the request.
    const restored = (shouldRestore(request) || signedInParam === "true") && (await konklav.restore()) !== null;
    if (inviteToken) return showInvite(restored);
    await follow(start(request, false, restored));
  }

  onMount(() => {
    main().catch((error) => {
      view = { kind: "message", text: message(error), retry: true };
    });
  });
</script>

<main>
  <div class="card" aria-live="polite">
    <RateLimit />
    {#if view.kind === "loading" || view.kind === "leaving"}
      <h1>{settings.title}</h1>
      <p class="muted">{view.kind === "loading" ? "Checking for a sign-in…" : "Signing you in…"}</p>
    {:else if view.kind === "message"}
      <h1>{settings.title}</h1>
      <p>{view.text}</p>
      {#if view.retry}
        <div class="stack">
          <button type="button" onclick={() => location.reload()}>Try again</button>
        </div>
      {/if}
    {:else if view.kind === "sign-in"}
      <SignIn
        {settings}
        {request}
        {busy}
        message={view.message}
        notice={view.notice}
        purpose={inviteToken ? "to accept your invite" : undefined}
        passkeys={settings.passkeys && passkeysSupported()}
        onPassword={password}
        onPasskey={passkey}
        onAutofill={settings.passkeys && passkeysSupported() ? autofill : undefined}
        onProvider={provider}
        onCancel={request ? cancel : undefined}
        onForgot={settings.password_reset ? () => (view = { kind: "reset-start", sent: false }) : undefined}
        onSignUp={inviteToken && inviteSignUp ? () => (view = { kind: "sign-up" }) : undefined}
      />
    {:else if view.kind === "reset-start"}
      <ResetStart
        title={settings.title}
        {busy}
        sent={view.sent}
        message={view.message}
        onSend={sendReset}
        onBack={() => (view = { kind: "sign-in" })}
      />
    {:else if view.kind === "reset"}
      <NewPassword
        title={settings.title}
        intro="Choose a new password. This signs you out everywhere."
        submit="Change password"
        {busy}
        message={view.message}
        onSubmit={completeReset}
      />
    {:else if view.kind === "sign-up"}
      <NewPassword
        title={settings.title}
        intro="Create an account to accept your invite."
        identifier
        submit="Create account"
        {busy}
        message={view.message}
        onSubmit={signUp}
        onBack={() => (view = { kind: "sign-in" })}
        back="I have an account"
      />
    {:else if view.kind === "invite"}
      {#if view.step.kind === "confirm"}
        <InviteConfirm
          title={settings.title}
          token={konklav.accessToken ?? ""}
          {busy}
          message={view.message}
          onAccept={acceptInvite}
          onSwitch={signOut}
        />
      {:else if view.step.kind === "password"}
        <NewPassword
          title={settings.title}
          intro="You've been invited. Choose a password for your account, or enter yours if you already have one."
          once
          submit="Accept invite"
          {busy}
          message={view.message}
          onSubmit={redeemEmailed}
        />
      {:else}
        <h1>{settings.title}</h1>
        <p>This invite has expired or was already used. Ask whoever sent it for a new one.</p>
      {/if}
    {:else if view.kind === "mfa"}
      <Mfa
        title={settings.title}
        {konklav}
        onDone={(tokens) => signedIn(tokens)}
        onCancel={() => {
          konklav.accessToken = null;
          view = { kind: "sign-in" };
        }}
      />
    {:else if view.kind === "no-access"}
      <RequestAccess
        title={settings.title}
        client={request ? requester(request) : ""}
        access={view.access}
        {busy}
        message={view.message}
        onAsk={askAccess}
        onCheck={checkAccess}
        onWithdraw={withdrawAccess}
        onSwitch={signOut}
        onCancel={cancel}
      />
    {:else if view.kind === "confirm"}
      <Confirm title={settings.title} app={request?.app ?? ""} {busy} onAllow={allow} onCancel={cancel} />
    {:else if view.kind === "account"}
      <Account
        title={settings.title}
        token={konklav.accessToken ?? ""}
        {busy}
        notice={view.notice}
        message={view.message}
        onTotp={() => (view = { kind: "totp" })}
        onChangePassword={() => (view = { kind: "change-password" })}
        onSignOutOthers={endOtherSessions}
        onSignOut={signOut}
      />
    {:else if view.kind === "change-password"}
      <ChangePassword
        title={settings.title}
        {busy}
        message={view.message}
        onSubmit={changeOwnPassword}
        onBack={() => (view = { kind: "account" })}
      />
    {:else if view.kind === "totp"}
      <Totp
        title={settings.title}
        {konklav}
        passkeys={settings.passkeys && passkeysSupported()}
        onDone={(notice) => (view = { kind: "account", notice })}
      />
    {/if}
  </div>
</main>
