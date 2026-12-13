<script lang="ts">
  // The person's own account, signed in without a login request: whom
  // they're signed in as, their password, passkeys
  // (`r[oidc.provider.login-page.passkeys]`), second factors
  // (`r[oidc.provider.login-page.factors]`), linked identity providers
  // (`r[oidc.provider.login-page.provider-link]`) and their other sessions.
  // Changes to how they sign in need a recent sign-in, so an older one
  // proves the password or a passkey again first.

  import { onMount } from "svelte";

  import StepUp from "./StepUp.svelte";
  import {
    activateFactor,
    enrollEmailFactor,
    factorRemovalProblem,
    factorsRequired,
    registerPasskey,
    removeFactor,
    removePasskey,
    shownIdentity,
    unlinked,
    type OwnCredential,
    type OwnFactor,
    type OwnPasskey,
  } from "./lib/account";
  import { KonklavError, claimsOf, type Konklav } from "./lib/api";
  import { errorText, needsStepUp } from "./lib/flow";
  import { formatDate, t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";
  import type { IdentityProvider, Settings } from "./lib/settings";

  interface Props {
    settings: Settings;
    konklav: Konklav;
    /** Whether the browser can use passkeys. */
    passkeys: boolean;
    busy: boolean;
    notice?: string;
    message?: string;
    onTotp: () => void;
    onChangePassword: () => void;
    onSignOutOthers: () => void;
    onSignOut: () => void;
    onLink: (provider: IdentityProvider) => void;
  }

  let {
    settings,
    konklav,
    passkeys,
    busy: outerBusy,
    notice: outerNotice,
    message: outerMessage,
    onTotp,
    onChangePassword,
    onSignOutOthers,
    onSignOut,
    onLink,
  }: Props = $props();

  type Mode =
    | { kind: "overview" }
    | { kind: "step-up"; then: () => Promise<void> }
    | { kind: "add-passkey" }
    | { kind: "email-factor" }
    | { kind: "email-code"; factor: OwnFactor; email: string };

  /** What the overview asks before doing. */
  type Asking =
    | { kind: "remove-passkey"; passkey: OwnPasskey }
    | { kind: "remove-factor"; factor: OwnFactor }
    | { kind: "sign-out-others" };

  let mode = $state<Mode>({ kind: "overview" });
  let asking = $state<Asking | null>(null);
  let credentials: OwnCredential[] = $state([]);
  let ownPasskeys: OwnPasskey[] = $state([]);
  let factors: OwnFactor[] = $state([]);
  let loaded = $state(false);
  let working = $state(false);
  let notice: string | undefined = $state();
  let error: string | null = $state(null);
  let label = $state("");
  let email = $state("");
  let code = $state("");

  /** Whether what the page said on arriving here still applies. */
  let arrived = $state(true);
  const busy = $derived(outerBusy || working);
  const shownNotice = $derived(notice ?? (arrived ? outerNotice : undefined));
  const shownError = $derived(error ?? (arrived ? outerMessage : undefined) ?? null);

  // Anything the person does here makes what they arrived with old news.
  let firstLook = true;
  $effect(() => {
    void mode.kind;
    void asking;
    if (firstLook) {
      firstLook = false;
      return;
    }
    arrived = false;
  });
  const who = $derived(shownIdentity(credentials));
  const subject = $derived(claimsOf(konklav.accessToken ?? "").sub);
  const hasPassword = $derived(credentials.some((c) => c.kind === "password"));
  const required = $derived(factorsRequired(credentials));
  const linkable = $derived(unlinked(settings.identity_providers, credentials));
  const linkedProviders = $derived(credentials.filter((c) => c.kind === "federated"));
  const offerPasskeys = $derived(settings.passkeys && passkeys);

  /** Whether the person said not now to adding a passkey, in this browser. */
  const NO_PASSKEY_KEY = "konklav-login:passkey-suggestion";
  let declined = $state(readDeclined());
  const suggestPasskey = $derived(offerPasskeys && loaded && ownPasskeys.length === 0 && !declined);

  function readDeclined(): boolean {
    try {
      return localStorage.getItem(NO_PASSKEY_KEY) === "declined";
    } catch {
      return false;
    }
  }

  function decline() {
    declined = true;
    try {
      localStorage.setItem(NO_PASSKEY_KEY, "declined");
    } catch {
      // Asked again next time, which is no harm.
    }
  }

  function providerName(id: string | undefined): string {
    return settings.identity_providers.find((p) => p.id === id)?.name ?? id ?? "";
  }

  async function load() {
    const [creds, keys, mfa] = await Promise.all([
      konklav.call<OwnCredential[]>("GET", "/credentials"),
      offerPasskeys ? konklav.call<OwnPasskey[]>("GET", "/passkeys") : Promise.resolve([]),
      konklav.call<OwnFactor[]>("GET", "/mfa"),
    ]);
    credentials = creds;
    ownPasskeys = keys;
    factors = mfa;
    loaded = true;
  }

  async function work(task: () => Promise<void>) {
    arrived = false;
    working = true;
    error = null;
    notice = undefined;
    try {
      await task();
    } catch (e) {
      error = errorText(e);
    } finally {
      working = false;
    }
  }

  /**
   * Runs a change to how the person signs in, proving them again first
   * when the sign-in is too old for it, or when Konklav says so.
   */
  function recently(task: () => Promise<void>) {
    const authTime = claimsOf(konklav.accessToken ?? "").auth_time;
    if (needsStepUp(authTime, Date.now() / 1000)) {
      mode = { kind: "step-up", then: task };
      return;
    }
    return work(async () => {
      try {
        await task();
      } catch (e) {
        if (e instanceof KonklavError && e.code === "FORBIDDEN") {
          mode = { kind: "step-up", then: task };
          return;
        }
        throw e;
      }
    });
  }

  function afterStepUp() {
    if (mode.kind !== "step-up") return;
    const task = mode.then;
    mode = { kind: "overview" };
    return work(task);
  }

  function addPasskey(event: SubmitEvent) {
    event.preventDefault();
    const name = label.trim();
    if (!name) return;
    return recently(async () => {
      const added = await registerPasskey(konklav, name);
      mode = { kind: "overview" };
      if (!added) return;
      label = "";
      await load();
      notice = t("account.passkeyAdded");
    });
  }

  function confirm() {
    const question = asking;
    asking = null;
    if (!question) return;
    switch (question.kind) {
      case "sign-out-others":
        return onSignOutOthers();
      case "remove-passkey":
        return recently(async () => {
          await removePasskey(konklav, question.passkey.id);
          await load();
          notice = t("account.passkeyRemoved");
        });
      case "remove-factor":
        return recently(async () => {
          await removeFactor(konklav, question.factor.id);
          await load();
          notice = t("account.factorRemoved");
        });
    }
  }

  function sendEmailCode(event: SubmitEvent) {
    event.preventDefault();
    const address = email.trim();
    if (!address) return;
    return recently(async () => {
      const factor = await enrollEmailFactor(konklav, address);
      mode = { kind: "email-code", factor, email: address };
    });
  }

  function activateEmail(event: SubmitEvent) {
    event.preventDefault();
    if (mode.kind !== "email-code") return;
    const id = mode.factor.id;
    return work(async () => {
      try {
        await activateFactor(konklav, id, code);
      } catch (e) {
        if (e instanceof KonklavError && e.code === "INVALID_CREDENTIALS") throw new Error(t("error.codeWrong"));
        throw e;
      }
      code = "";
      email = "";
      mode = { kind: "overview" };
      await load();
      notice = t("account.emailFactorDone");
    });
  }

  /** Leaves setting up codes by email, removing a factor never turned on. */
  async function leaveEmailFactor() {
    if (mode.kind === "email-code") {
      const id = mode.factor.id;
      try {
        await removeFactor(konklav, id);
      } catch {
        // Left inactive: it completes nothing, and shows as not turned on.
      }
    }
    mode = { kind: "overview" };
    await work(load);
  }

  function factorName(factor: OwnFactor): string {
    return factor.kind === "totp" ? t("account.factorApp") : t("account.factorEmail");
  }

  const removalProblem = $derived(
    asking?.kind === "remove-factor" ? factorRemovalProblem(asking.factor, factors, required) : null,
  );

  onMount(() => {
    work(load).then(() => (arrived = true));
  });
</script>

<h1>{settings.title}</h1>
{#if shownError}
  <p class="error" role="alert">{shownError}</p>
{/if}
{#if shownNotice}
  <p class="notice" role="status">{shownNotice}</p>
{/if}

{#if mode.kind === "step-up"}
  <StepUp {konklav} passkeys={offerPasskeys} onDone={afterStepUp} onCancel={() => (mode = { kind: "overview" })} />
{:else if mode.kind === "add-passkey"}
  <h2>{t("account.addPasskey")}</h2>
  <form onsubmit={addPasskey}>
    <fieldset disabled={busy}>
      <label>
        {t("account.passkeyName")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="label"
          type="text"
          maxlength="100"
          required
          autofocus
          aria-describedby="passkey-name-hint"
          bind:value={label}
        />
      </label>
      <p class="muted" id="passkey-name-hint">{t("account.passkeyNameHint")}</p>
      <button type="submit">{t("account.addPasskey")}</button>
    </fieldset>
  </form>
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={() => (mode = { kind: "overview" })}>
      {t("common.back")}
    </button>
  </div>
{:else if mode.kind === "email-factor"}
  <h2>{t("account.addEmailFactor")}</h2>
  <p class="muted">{t("account.emailFactorIntro")}</p>
  <form onsubmit={sendEmailCode}>
    <fieldset disabled={busy}>
      <label>
        {t("common.email")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="email"
          type="email"
          autocomplete="email"
          autocapitalize="none"
          spellcheck="false"
          required
          autofocus
          bind:value={email}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("account.emailFactorSend")}</button>
    </fieldset>
  </form>
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={leaveEmailFactor}>{t("common.back")}</button>
  </div>
{:else if mode.kind === "email-code"}
  <h2>{t("account.addEmailFactor")}</h2>
  <p class="muted">{t("account.emailFactorSent", { email: mode.email })}</p>
  <form onsubmit={activateEmail}>
    <fieldset disabled={busy}>
      <label>
        {t("common.code")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="code"
          type="text"
          inputmode="numeric"
          pattern="[0-9]*"
          maxlength="10"
          autocomplete="one-time-code"
          required
          autofocus
          bind:value={code}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("totp.turnOn")}</button>
    </fieldset>
  </form>
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={leaveEmailFactor}>{t("common.back")}</button>
  </div>
{:else}
  <p>
    {#if who}
      {t("account.signedInAs", { who })}
    {:else}
      {t("account.signedIn")}
    {/if}
  </p>
  <p class="muted">{t("account.subject", { id: subject ?? "" })}</p>

  {#if suggestPasskey && !asking}
    <div class="confirm" role="group" aria-labelledby="suggest-passkey">
      <p id="suggest-passkey">{t("account.suggestPasskey")}</p>
      <div class="stack">
        <button type="button" disabled={busy} onclick={() => (mode = { kind: "add-passkey" })}>
          {t("account.addPasskey")}
        </button>
        <button type="button" class="secondary" disabled={busy} onclick={decline}>{t("account.notNow")}</button>
      </div>
    </div>
  {/if}

  {#if asking}
    <div class="confirm" role="group" aria-labelledby="asking">
      <p id="asking">
        {#if asking.kind === "sign-out-others"}
          {t("account.signOutOthersAsk")}
        {:else if asking.kind === "remove-passkey"}
          {t("account.removePasskey", { name: asking.passkey.label })}
        {:else if removalProblem}
          {removalProblem}
        {:else}
          {t("account.removeFactor")}
        {/if}
      </p>
      <div class="stack">
        {#if !removalProblem}
          <button type="button" class={asking.kind === "sign-out-others" ? "" : "danger"} disabled={busy} onclick={confirm}>
            {asking.kind === "sign-out-others" ? t("account.signOutOthers") : t("common.remove")}
          </button>
        {/if}
        <button type="button" class="secondary" disabled={busy} onclick={() => (asking = null)}>
          {removalProblem ? t("common.back") : t("common.cancel")}
        </button>
      </div>
    </div>
  {:else}
    {#if hasPassword || !loaded}
      <section aria-labelledby="password-heading">
        <h2 id="password-heading">{t("account.password")}</h2>
        <div class="stack">
          <button type="button" class="secondary" disabled={busy} onclick={onChangePassword}>
            {t("account.changePassword")}
          </button>
        </div>
      </section>
    {/if}

    {#if offerPasskeys}
      <section aria-labelledby="passkeys-heading">
        <h2 id="passkeys-heading">{t("account.passkeys")}</h2>
        {#if loaded && ownPasskeys.length === 0}
          <p class="muted">{t("account.passkeysNone")}</p>
        {/if}
        <ul class="items">
          {#each ownPasskeys as passkey (passkey.id)}
            <li>
              <span>
                <strong>{passkey.label}</strong>
                <span class="muted">
                  {t("account.passkeyUsed", {
                    created: formatDate(passkey.created_at),
                    used: passkey.last_used_at ? formatDate(passkey.last_used_at) : t("common.never"),
                  })}
                </span>
              </span>
              <button
                type="button"
                class="link"
                disabled={busy}
                onclick={() => (asking = { kind: "remove-passkey", passkey })}>{t("common.remove")}</button
              >
            </li>
          {/each}
        </ul>
        <div class="stack">
          <button type="button" class="secondary" disabled={busy} onclick={() => (mode = { kind: "add-passkey" })}>
            {t("account.addPasskey")}
          </button>
        </div>
      </section>
    {/if}

    <section aria-labelledby="factors-heading">
      <h2 id="factors-heading">{t("account.factors")}</h2>
      {#if loaded && factors.length === 0}
        <p class="muted">{t("account.factorsNone")}</p>
      {/if}
      <ul class="items">
        {#each factors as factor (factor.id)}
          <li>
            <span>
              <strong>{factorName(factor)}</strong>
              <span class="muted">
                {t("account.factorAdded", { created: formatDate(factor.created_at) })}{factor.active
                  ? ""
                  : ` · ${t("account.factorInactive")}`}
              </span>
            </span>
            <button
              type="button"
              class="link"
              disabled={busy}
              onclick={() => (asking = { kind: "remove-factor", factor })}>{t("common.remove")}</button
            >
          </li>
        {/each}
      </ul>
      <div class="stack">
        <button type="button" class="secondary" disabled={busy} onclick={onTotp}>{t("account.addApp")}</button>
        {#if settings.email_factors}
          <button type="button" class="secondary" disabled={busy} onclick={() => (mode = { kind: "email-factor" })}>
            {t("account.addEmailFactor")}
          </button>
        {/if}
      </div>
    </section>

    {#if linkedProviders.length > 0 || linkable.length > 0}
      <section aria-labelledby="linked-heading">
        <h2 id="linked-heading">{t("account.linked")}</h2>
        <ul class="items">
          {#each linkedProviders as credential (credential.id)}
            <li>
              <span>
                {credential.email
                  ? t("account.linkedAs", { provider: providerName(credential.provider), email: credential.email })
                  : t("account.linkedAt", { provider: providerName(credential.provider) })}
              </span>
            </li>
          {/each}
        </ul>
        {#if linkable.length > 0}
          <div class="stack">
            {#each linkable as provider (provider.id)}
              <button type="button" class="secondary" disabled={busy} onclick={() => onLink(provider)}>
                {t("account.link", { provider: provider.name })}
              </button>
            {/each}
          </div>
        {/if}
      </section>
    {/if}

    <section aria-labelledby="sessions-heading">
      <h2 id="sessions-heading">{t("account.sessions")}</h2>
      <p class="muted">{t("account.clients")}</p>
      <div class="stack">
        <button type="button" class="secondary" disabled={busy} onclick={() => (asking = { kind: "sign-out-others" })}>
          {t("account.signOutOthers")}
        </button>
        <button type="button" class="secondary" disabled={busy} onclick={onSignOut}>{t("common.signOut")}</button>
      </div>
    </section>
  {/if}
{/if}
