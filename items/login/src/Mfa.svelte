<script lang="ts">
  // Completes MFA in a partial session: a code from one of the person's
  // factors. When they have none yet and their account awaits MFA setup,
  // as one signed up with an invite that requires MFA does, they set up an
  // authenticator app first and complete MFA with its code
  // (`r[oidc.provider.login-page.mfa-setup]`).

  import { onMount } from "svelte";

  import Qr from "./Qr.svelte";
  import { KonklavError, type Konklav, type Tokens } from "./lib/api";
  import { errorText, groupedSecret, setsUpFactor } from "./lib/flow";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Factor {
    id: string;
    kind: "totp" | "email_code" | string;
  }

  interface Enrollment {
    factor_id: string;
    secret: string;
    uri: string;
  }

  interface Props {
    title: string;
    konklav: Konklav;
    onDone: (tokens: Tokens) => void;
    onCancel: () => void;
  }

  let { title, konklav, onDone, onCancel }: Props = $props();

  let factors: Factor[] = $state([]);
  let loading = $state(true);
  let chosen: string = $state("");
  let code = $state("");
  let busy = $state(false);
  let sent = $state(false);
  let error: string | null = $state(null);
  let more = $state(false);
  /** An authenticator app being set up, to complete MFA with. */
  let setup: Enrollment | null = $state(null);
  let codeField: HTMLInputElement | undefined = $state();

  const factor = $derived(factors.find((f) => f.id === chosen));
  const label = (f: Factor) => (f.kind === "totp" ? t("mfa.app") : f.kind === "email_code" ? t("mfa.email") : f.kind);

  async function list() {
    loading = true;
    try {
      // A partial session sees only its active factors.
      factors = await konklav.call<Factor[]>("GET", "/mfa");
    } finally {
      loading = false;
    }
    chosen = factors[0]?.id ?? "";
    sent = false;
    if (setsUpFactor(factors.length)) await setUp();
  }

  /**
   * Enrolls an authenticator app, which Konklav allows a partial session
   * only while its account awaits MFA setup.
   */
  async function setUp() {
    error = null;
    try {
      setup = await konklav.call<Enrollment>("POST", "/mfa/totp");
    } catch (e) {
      if (e instanceof KonklavError && e.code === "FORBIDDEN") {
        error = factors.length === 0 ? t("error.mfaNone") : t("error.mfaAnother");
        return;
      }
      throw e;
    }
  }

  async function busyWith(task: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await task();
    } catch (e) {
      error = errorText(e);
    } finally {
      busy = false;
    }
  }

  const setUpAnother = () => busyWith(setUp);

  const send = () =>
    busyWith(async () => {
      if (!factor) return;
      await konklav.call("POST", `/mfa/${encodeURIComponent(factor.id)}/send`);
      sent = true;
    });

  async function prove(factorId: string, wrongCode: string) {
    busy = true;
    error = null;
    try {
      const tokens = await konklav.tokens("POST", "/login/mfa", { factor_id: factorId, code: code.trim() });
      code = "";
      setup = null;
      if (tokens.token_kind === "partial") {
        // The credential requires another factor.
        more = true;
        await list();
        return;
      }
      onDone(tokens);
    } catch (e) {
      error = e instanceof KonklavError && e.code === "INVALID_CREDENTIALS" ? wrongCode : errorText(e);
      codeField?.focus();
    } finally {
      busy = false;
    }
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (setup) return prove(setup.factor_id, t("error.totpWrong"));
    if (!factor) return;
    return prove(factor.id, t("error.codeWrong"));
  }

  onMount(() => {
    list().catch((e) => (error = errorText(e)));
  });
</script>

{#snippet codeInput()}
  <label>
    {t("common.code")}
    <!-- svelte-ignore a11y_autofocus -->
    <input
      bind:this={codeField}
      name="code"
      type="text"
      inputmode="numeric"
      pattern="[0-9]*"
      maxlength="10"
      autocomplete="one-time-code"
      required
      autofocus
      aria-describedby={error ? "mfa-error" : undefined}
      aria-invalid={error ? "true" : undefined}
      bind:value={code}
    />
  </label>
{/snippet}

<h1>{title}</h1>
{#if setup}
  <p>{t("totp.title")}</p>
  <p class="muted">{t("mfa.setupNeeded")}</p>
{:else if loading}
  <p class="muted" role="status">{t("mfa.loading")}</p>
{:else}
  <p class="muted">{more ? t("mfa.oneMore") : t("mfa.confirm")}</p>
{/if}

{#if error}
  <p class="error" id="mfa-error" role="alert">{error}</p>
{/if}

{#if setup}
  <Qr value={setup.uri} />
  <code class="secret">{groupedSecret(setup.secret)}</code>
  <p><a href={setup.uri}>{t("totp.open")}</a></p>
  <form onsubmit={submit}>
    <fieldset disabled={busy}>
      {@render codeInput()}
      <button type="submit" disabled={limit.active}>{t("mfa.turnOnContinue")}</button>
    </fieldset>
  </form>
{:else if factors.length > 0}
  <form onsubmit={submit}>
    <fieldset disabled={busy}>
      {#if factors.length > 1}
        <label>
          {t("mfa.method")}
          <select bind:value={chosen} onchange={() => (sent = false)}>
            {#each factors as f (f.id)}
              <option value={f.id}>{label(f)}</option>
            {/each}
          </select>
        </label>
      {/if}
      {#if factor?.kind === "email_code" && !sent}
        <button type="button" disabled={limit.active} onclick={send}>{t("mfa.emailMe")}</button>
      {:else}
        {#if factor?.kind === "email_code"}
          <p class="muted" role="status">{t("mfa.emailSent")}</p>
        {/if}
        {@render codeInput()}
        <button type="submit" disabled={limit.active}>{t("common.continue")}</button>
        {#if factor?.kind === "email_code"}
          <button type="button" class="link" disabled={limit.active} onclick={send}>{t("mfa.resend")}</button>
        {/if}
      {/if}
    </fieldset>
  </form>
  {#if more}
    <div class="stack">
      <button type="button" class="secondary" disabled={busy} onclick={setUpAnother}>{t("mfa.setUpAnother")}</button>
    </div>
  {/if}
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onCancel}>{t("mfa.startOver")}</button>
</div>
