<script lang="ts">
  // Completes MFA in a partial session: a code from one of the person's
  // factors. When they have none yet and their account awaits MFA setup,
  // as one signed up with an invite that requires MFA does, they set up an
  // authenticator app first and complete MFA with its code
  // (`r[oidc.provider.login-page.mfa-setup]`).

  import { onMount } from "svelte";

  import { KonklavError, type Konklav, type Tokens } from "./lib/api";
  import { errorText, groupedSecret, setsUpFactor } from "./lib/flow";
  import { limit } from "./lib/limit.svelte";
  import Qr from "./Qr.svelte";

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
  let chosen: string = $state("");
  let code = $state("");
  let busy = $state(false);
  let sent = $state(false);
  let error: string | null = $state(null);
  let more = $state(false);
  /** An authenticator app being set up, to complete MFA with. */
  let setup: Enrollment | null = $state(null);

  const factor = $derived(factors.find((f) => f.id === chosen));
  const label = (f: Factor) =>
    f.kind === "totp" ? "Authenticator app" : f.kind === "email_code" ? "Code by email" : f.kind;
  const message = errorText;

  async function list() {
    // A partial session sees only its active factors.
    factors = await konklav.call<Factor[]>("GET", "/mfa");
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
        error =
          factors.length === 0
            ? "This account needs a second factor, but has none set up. Ask an administrator for help."
            : "This account needs another second factor. Ask an administrator for help.";
        return;
      }
      throw e;
    }
  }

  const setUpAnother = async () => {
    busy = true;
    try {
      await setUp();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  };

  async function send() {
    if (!factor) return;
    busy = true;
    error = null;
    try {
      await konklav.call("POST", `/mfa/${encodeURIComponent(factor.id)}/send`);
      sent = true;
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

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
      error = e instanceof KonklavError && e.code === "INVALID_CREDENTIALS" ? wrongCode : message(e);
    } finally {
      busy = false;
    }
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (setup) {
      return prove(setup.factor_id, "That code isn't right. Check the app's clock and try the newest code.");
    }
    if (!factor) return;
    return prove(factor.id, "That code isn't right. Try again.");
  }

  onMount(() => {
    list().catch((e) => (error = message(e)));
  });
</script>

<h1>{title}</h1>
{#if setup}
  <p>Set up an authenticator app</p>
  <p class="muted">
    This account needs a second factor. Scan this QR code with an authenticator app such as 1Password, Google
    Authenticator or Authy, or type in the key below; on a phone, open the link instead. Then enter the code the app
    shows.
  </p>
{:else}
  <p class="muted">{more ? "One more step to confirm it's you." : "Confirm it's you with your second factor."}</p>
{/if}

{#if error}
  <p class="error" role="alert">{error}</p>
{/if}

{#if setup}
  <Qr value={setup.uri} />
  <code class="secret">{groupedSecret(setup.secret)}</code>
  <p><a href={setup.uri}>Open in an authenticator app</a></p>
  <form onsubmit={submit}>
    <label>
      Code
      <!-- svelte-ignore a11y_autofocus -->
      <input
        name="code"
        type="text"
        inputmode="numeric"
        autocomplete="one-time-code"
        required
        autofocus
        bind:value={code}
      />
    </label>
    <button type="submit" disabled={busy || limit.active}>Turn on and continue</button>
  </form>
{:else if factors.length > 0}
  <form onsubmit={submit}>
    {#if factors.length > 1}
      <label>
        Method
        <select bind:value={chosen} onchange={() => (sent = false)}>
          {#each factors as f (f.id)}
            <option value={f.id}>{label(f)}</option>
          {/each}
        </select>
      </label>
    {/if}
    {#if factor?.kind === "email_code" && !sent}
      <button type="button" disabled={busy || limit.active} onclick={send}>Email me a code</button>
    {:else}
      {#if factor?.kind === "email_code"}
        <p class="muted">We've sent a code to your email address.</p>
      {/if}
      <label>
        Code
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="code"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          required
          autofocus
          bind:value={code}
        />
      </label>
      <button type="submit" disabled={busy || limit.active}>Continue</button>
    {/if}
  </form>
  {#if more}
    <div class="stack">
      <button type="button" class="secondary" disabled={busy} onclick={setUpAnother}>
        Set up another authenticator app
      </button>
    </div>
  {/if}
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onCancel}>Start over</button>
</div>
