<script lang="ts">
  // The login page. Konklav sends the browser here with
  // `?login_request=<id>` when an OIDC client or a native app on this
  // computer starts a sign-in; opened without one, it shows the person's
  // account: their password, passkeys, second factors, linked identity
  // providers and other sessions. It also handles links with their tokens
  // in the fragment: `#reset=<token>` sets a new password, `#invite=<token>`
  // redeems an invite, and `#email-link=<token>` signs in.
  //
  // Nothing secret goes to web storage: the refresh token is Konklav's
  // HttpOnly cookie, the access token lives in `konklav` only, and the DPoP
  // key is a non-extractable CryptoKey (see lib/dpop.ts).

  import { onMount, tick } from "svelte";

  import Account from "./Account.svelte";
  import ChangePassword from "./ChangePassword.svelte";
  import Confirm from "./Confirm.svelte";
  import EmailLink from "./EmailLink.svelte";
  import InviteConfirm from "./InviteConfirm.svelte";
  import Mfa from "./Mfa.svelte";
  import NewPassword from "./NewPassword.svelte";
  import PhoneCode from "./PhoneCode.svelte";
  import RateLimit from "./RateLimit.svelte";
  import RequestAccess from "./RequestAccess.svelte";
  import ResetStart from "./ResetStart.svelte";
  import SignIn from "./SignIn.svelte";
  import Totp from "./Totp.svelte";
  import { changePassword, signOutOthers, startLink } from "./lib/account";
  import { Konklav, KonklavError, apiBase, claimsOf, type Tokens } from "./lib/api";
  import { offerPasskeys } from "./lib/autofill";
  import { applyBrand } from "./lib/brand";
  import { thumbprint } from "./lib/dpop";
  import {
    NoAccess,
    accessRequestPath,
    afterNoAccess,
    afterRefusedAccept,
    emailLinkError,
    errorText,
    federationError,
    inviteError,
    inviteStep,
    needsConfirmation,
    normalizePhone,
    passwordChangeError,
    phoneCodeError,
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
  import { backTo, isNested } from "./lib/history";
  import { t } from "./lib/i18n";
  import {
    linkFrom,
    recallInvite,
    recallProvider,
    rememberInvite,
    rememberProvider,
    withoutFragment,
  } from "./lib/links";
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
    | { kind: "email-link"; sent: boolean; message?: string }
    | { kind: "phone"; sentTo: string | null; message?: string }
    | { kind: "invite"; step: Exclude<InviteStep, { kind: "sign-in" }>; message?: string }
    | { kind: "sign-up"; message?: string }
    | { kind: "confirm" }
    | { kind: "no-access"; tenant: string; access: AccessRequest | null; message?: string }
    | { kind: "leaving"; text?: string };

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
  /**
   * An identity provider whose account wasn't linked to anyone: once the
   * person signs in another way, the page links it.
   */
  let linkAfter: string | null = $state(null);
  let card: HTMLElement | undefined = $state();

  const message = errorText;
  const passkeys = $derived(settings.passkeys && passkeysSupported());

  function providerName(provider: string): string {
    return settings.identity_providers.find((p) => p.id === provider)?.name ?? provider;
  }

  function leave(url: string, text?: string) {
    view = { kind: "leaving", text };
    location.replace(url);
  }

  /**
   * Opens a view reached from sign-in or the account by a button, with an
   * entry in the tab's history, so Back returns from it.
   */
  function go(next: View) {
    if (isNested(next.kind) && !isNested(view.kind)) history.pushState({ nested: next.kind }, "");
    view = next;
  }

  /** Back from a nested view, as the browser's Back button goes. */
  function back() {
    if (history.state?.nested) history.back();
    else if (isNested(view.kind)) view = { kind: backTo(view.kind) };
  }

  async function reject(error: string) {
    if (!id) return;
    const { redirect_to } = await konklav.call<{ redirect_to: string }>("POST", `${path(id)}/reject`, { error });
    leave(redirect_to);
  }

  /** Enters the tenant the request names, then accepts the request with this session. */
  async function accept(notice?: string) {
    if (!id || !request) {
      view = { kind: "account", notice };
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
        if (error instanceof KonklavError && error.code === "FORBIDDEN") throw new NoAccess(tenant, t("app.noAccess"));
        throw error;
      }
    }
    const { redirect_to } = await konklav.call<{ redirect_to: string }>("POST", `${path(id)}/accept`);
    leave(redirect_to);
  }

  async function follow(step: Start, reason?: string, notice?: string): Promise<void> {
    switch (step.kind) {
      case "expired":
        view = { kind: "message", text: t("app.expired") };
        return;
      case "reject":
        return reject(step.error);
      case "accept":
        try {
          return await accept(notice);
        } catch (error) {
          if (error instanceof NoAccess) return noAccess(error);
          // Such as a sign-in too old for the request's max_age.
          konklav.accessToken = null;
          return follow(afterRefusedAccept(request!), message(error));
        }
      case "sign-in":
        view = { kind: "sign-in", message: reason, notice };
        return;
      case "account":
        view = { kind: "account", notice };
        return;
    }
  }

  /**
   * Starts linking an identity provider's account to the person signed in,
   * coming back to this request, if any, once the provider is done.
   */
  // r[impl oidc.provider.login-page.provider-link]
  async function link(provider: string) {
    rememberForReturn(id);
    const url = await startLink(konklav, provider, settings.return_to);
    leave(url, t("app.linking", { provider: providerName(provider) }));
  }

  /**
   * Signed in with a full session: redeems the invite a link named, unless
   * signing in redeemed it already, links the provider that wasn't, then on
   * to the client, if any.
   */
  async function proceed() {
    let notice: string | undefined;
    if (inviteToken) {
      if (!inviteRedeemed) await konklav.call("POST", "/invites/redeem", { token: inviteToken });
      inviteToken = null;
      inviteRedeemed = false;
      notice = t("app.inviteAccepted");
    }
    if (linkAfter) {
      const provider = linkAfter;
      linkAfter = null;
      return link(provider);
    }
    return accept(notice);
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
      if (error instanceof NoAccess) await noAccess(error, t("access.notYet"));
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
      view = { kind: "sign-in", message: text, notice: linkNotice() };
    } finally {
      busy = false;
    }
  }

  /** What the sign-in view says while a provider waits to be linked. */
  function linkNotice(): string | undefined {
    return linkAfter ? t("app.linkFirst", { provider: providerName(linkAfter) }) : undefined;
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
      rememberProvider(chosen.id);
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
        view = { kind: "sign-in", notice: t("app.passwordChangedSignIn") };
      },
      (code, text) => (view = { kind: "reset", message: resetError(code, text) }),
    );

  // r[impl oidc.provider.login-page.passwordless]
  const sendEmailLink = (email: string) =>
    busyWith(
      async () => {
        await konklav.call("POST", "/login/email-link/start", { email });
        view = { kind: "email-link", sent: true };
      },
      (_code, text) => (view = { kind: "email-link", sent: false, message: text }),
    );

  /** Signs in with the token of an emailed link. */
  // r[impl oidc.provider.login-page.passwordless]
  async function completeEmailLink(token: string) {
    view = { kind: "leaving", text: t("emailLink.signingIn") };
    try {
      const tokens = await konklav.tokens("POST", "/login/email-link/complete", { token, client: "browser" });
      await signedIn(tokens);
    } catch (error) {
      const code = error instanceof KonklavError ? error.code : undefined;
      view = { kind: "sign-in", message: emailLinkError(code, message(error)) };
    }
  }

  // r[impl oidc.provider.login-page.passwordless]
  const sendPhoneCode = (phone: string) => {
    const number = normalizePhone(phone);
    return busyWith(
      async () => {
        await konklav.call("POST", "/login/phone/start", { phone: number });
        view = { kind: "phone", sentTo: number };
      },
      (_code, text) => (view = { kind: "phone", sentTo: null, message: text }),
    );
  };

  const completePhone = (phone: string, code: string) =>
    busyWith(
      async () => {
        const tokens = await konklav.tokens("POST", "/login/phone/complete", { phone, code, client: "browser" });
        await signedIn(tokens);
      },
      (errorCode, text) => (view = { kind: "phone", sentTo: phone, message: phoneCodeError(errorCode, text) }),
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

  const linkFromAccount = (chosen: IdentityProvider) =>
    busyWith(
      () => link(chosen.id),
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
    const fragmentLink = linkFrom(page.hash);
    if (page.hash) history.replaceState(null, "", withoutFragment(page));
    if (fragmentLink?.kind === "reset") resetToken = fragmentLink.token;
    if (fragmentLink?.kind === "invite") inviteToken = fragmentLink.token;
    const found = requestId(page.search);
    id = found.id;
    // Back from an identity provider: `?signed_in=…`, `?linked=…` or
    // `?error=…` on the provider's return URL, with the request recalled
    // from this tab.
    const signedInParam = page.searchParams.get("signed_in");
    const linkedParam = page.searchParams.get("linked");
    const providerError = page.searchParams.get("error");
    const returned = signedInParam !== null || linkedParam !== null || providerError !== null;
    const startedAt = returned ? recallProvider() : null;
    if (returned) {
      id ??= recallAfterReturn();
      inviteToken ??= recallInvite();
      history.replaceState(null, "", `${page.pathname}${id ? `?login_request=${encodeURIComponent(id)}` : ""}`);
    }
    settings = await loading;
    document.title = settings.title;
    applyBrand(settings, document);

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
    if (fragmentLink?.kind === "email-link") return completeEmailLink(fragmentLink.token);

    if (providerError !== null && startedAt === null && (await konklav.restore()) !== null) {
      // Linking a provider failed, for someone who stays signed in.
      if (!request) {
        view = { kind: "account", message: federationError(providerError) };
        return;
      }
      return follow(start(request, false, true));
    }
    if (providerError !== null) {
      // An account the provider knows but nobody here has linked: sign in
      // another way, and the page links it.
      if (
        providerError === "account_not_linked" &&
        startedAt &&
        settings.identity_providers.some((p) => p.id === startedAt)
      ) {
        linkAfter = startedAt;
      }
      view = { kind: "sign-in", message: federationError(providerError), notice: linkNotice() };
      return;
    }
    if (signedInParam === "mfa_required") {
      await konklav.tokens("POST", "/login/oidc/partial");
      view = { kind: "mfa" };
      return;
    }
    // A sign-in at the provider just now counts even with prompt=login,
    // which only rules out sessions from before the request.
    const restored =
      (shouldRestore(request) || signedInParam === "true" || linkedParam !== null) &&
      (await konklav.restore()) !== null;
    if (inviteToken) return showInvite(restored);
    await follow(start(request, false, restored), undefined, linkedParam === "true" ? t("app.linked") : undefined);
  }

  // A new view takes focus to its heading, unless something in it took
  // focus already, such as a field with `autofocus`, so a screen reader
  // reads where the person is now.
  let previous: View["kind"] = "loading";
  $effect(() => {
    const kind = view.kind;
    if (kind === previous) return;
    const first = previous === "loading";
    previous = kind;
    if (first) return;
    tick().then(() =>
      requestAnimationFrame(() => {
        if (!card || card.contains(document.activeElement)) return;
        const heading = card.querySelector<HTMLElement>("h1");
        if (!heading) return;
        heading.tabIndex = -1;
        heading.focus();
      }),
    );
  });

  onMount(() => {
    // Back from a nested view (reset, sign-up, a sign-in link or code,
    // changing the password, an authenticator app) returns to where it was
    // opened, instead of leaving the page and its login request.
    const onPopState = () => {
      if (isNested(view.kind)) view = { kind: backTo(view.kind) };
    };
    addEventListener("popstate", onPopState);
    main().catch((error) => {
      view = { kind: "message", text: message(error), retry: true };
    });
    return () => removeEventListener("popstate", onPopState);
  });
</script>

<main>
  <div class="card" bind:this={card}>
    {#if settings.logo}
      <img class="logo" src="brand/logo" alt="" />
    {/if}
    <RateLimit />
    {#if view.kind === "loading" || view.kind === "leaving"}
      <h1>{settings.title}</h1>
      <p class="muted" role="status">
        {view.kind === "loading" ? t("app.checking") : (view.text ?? t("app.leaving"))}
      </p>
    {:else if view.kind === "message"}
      <h1>{settings.title}</h1>
      <p>{view.text}</p>
      {#if view.retry}
        <div class="stack">
          <button type="button" onclick={() => location.reload()}>{t("common.tryAgain")}</button>
        </div>
      {/if}
    {:else if view.kind === "sign-in"}
      <SignIn
        {settings}
        {request}
        {busy}
        message={view.message}
        notice={view.notice}
        purpose={inviteToken ? t("signIn.forInvite") : undefined}
        {passkeys}
        onPassword={password}
        onPasskey={passkey}
        onAutofill={passkeys ? autofill : undefined}
        onProvider={provider}
        onCancel={request ? cancel : undefined}
        onForgot={settings.password_reset ? () => go({ kind: "reset-start", sent: false }) : undefined}
        onSignUp={inviteToken && inviteSignUp ? () => go({ kind: "sign-up" }) : undefined}
        onEmailLink={settings.email_link && !inviteToken ? () => go({ kind: "email-link", sent: false }) : undefined}
        onPhone={settings.phone_code && !inviteToken ? () => go({ kind: "phone", sentTo: null }) : undefined}
      />
    {:else if view.kind === "reset-start"}
      <ResetStart
        title={settings.title}
        {busy}
        sent={view.sent}
        message={view.message}
        onSend={sendReset}
        onBack={back}
      />
    {:else if view.kind === "email-link"}
      <EmailLink
        title={settings.title}
        {busy}
        sent={view.sent}
        message={view.message}
        onSend={sendEmailLink}
        onBack={back}
      />
    {:else if view.kind === "phone"}
      <PhoneCode
        title={settings.title}
        {busy}
        sentTo={view.sentTo}
        message={view.message}
        onSend={sendPhoneCode}
        onCode={completePhone}
        onBack={back}
      />
    {:else if view.kind === "reset"}
      <NewPassword
        title={settings.title}
        intro={t("reset.choose")}
        submit={t("reset.submit")}
        {busy}
        message={view.message}
        onSubmit={completeReset}
      />
    {:else if view.kind === "sign-up"}
      <NewPassword
        title={settings.title}
        intro={t("signUp.intro")}
        identifier
        submit={t("signUp.submit")}
        {busy}
        message={view.message}
        onSubmit={signUp}
        onBack={back}
        back={t("signUp.haveAccount")}
      />
    {:else if view.kind === "invite"}
      {#if view.step.kind === "confirm"}
        <InviteConfirm
          title={settings.title}
          {konklav}
          {busy}
          message={view.message}
          onAccept={acceptInvite}
          onSwitch={signOut}
        />
      {:else if view.step.kind === "password"}
        <NewPassword
          title={settings.title}
          intro={t("invite.passwordIntro")}
          once
          submit={t("invite.accept")}
          {busy}
          message={view.message}
          onSubmit={redeemEmailed}
        />
      {:else}
        <h1>{settings.title}</h1>
        <p>{t("app.inviteUnusable")}</p>
      {/if}
    {:else if view.kind === "mfa"}
      <Mfa
        title={settings.title}
        {konklav}
        onDone={(tokens) => signedIn(tokens)}
        onCancel={() => {
          konklav.accessToken = null;
          view = { kind: "sign-in", notice: linkNotice() };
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
        {settings}
        {konklav}
        {passkeys}
        {busy}
        notice={view.notice}
        message={view.message}
        onTotp={() => go({ kind: "totp" })}
        onChangePassword={() => go({ kind: "change-password" })}
        onSignOutOthers={endOtherSessions}
        onSignOut={signOut}
        onLink={linkFromAccount}
      />
    {:else if view.kind === "change-password"}
      <ChangePassword
        title={settings.title}
        {busy}
        message={view.message}
        onSubmit={changeOwnPassword}
        onBack={back}
      />
    {:else if view.kind === "totp"}
      <Totp
        title={settings.title}
        {konklav}
        {passkeys}
        onDone={(notice) => (view = { kind: "account", notice })}
      />
    {/if}
  </div>
</main>
