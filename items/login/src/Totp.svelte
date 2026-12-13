<script lang="ts">
  // Sets up an authenticator app (`r[oidc.provider.login-page.totp]`):
  // enrolls an inactive TOTP factor, shows its seed, and activates it with a
  // code from the app. Changing factors needs a recent sign-in, so an older
  // one proves the password or a passkey again first.

  import { onMount } from "svelte";

  import { KonklavError, claimsOf, type Konklav } from "./lib/api";
  import { errorText, groupedSecret, needsStepUp } from "./lib/flow";
  import { limit } from "./lib/limit.svelte";
  import { getAssertion, type RequestOptionsJson } from "./lib/webauthn";
  import Qr from "./Qr.svelte";

  interface Factor {
    id: string;
    kind: string;
    active: boolean;
  }

  interface Enrollment {
    factor_id: string;
    secret: string;
    uri: string;
  }

  interface Props {
    title: string;
    konklav: Konklav;
    passkeys: boolean;
    onDone: (notice?: string) => void;
  }

  let { title, konklav, passkeys, onDone }: Props = $props();

  type Step = { kind: "intro" } | { kind: "step-up" } | { kind: "enroll"; enrollment: Enrollment };

  let step: Step = $state({ kind: "intro" });
  let apps = $state(0);
  let busy = $state(false);
  let error: string | null = $state(null);
  let password = $state("");
  let code = $state("");

  const message = errorText;
  const grouped = groupedSecret;

  async function work(task: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await task();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function enroll() {
    try {
      const enrollment = await konklav.call<Enrollment>("POST", "/mfa/totp");
      step = { kind: "enroll", enrollment };
    } catch (e) {
      // The sign-in is older than Konklav allows for changing factors.
      if (e instanceof KonklavError && e.code === "FORBIDDEN" && step.kind !== "step-up") {
        step = { kind: "step-up" };
        return;
      }
      throw e;
    }
  }

  const begin = () =>
    work(async () => {
      const authTime = claimsOf(konklav.accessToken ?? "").auth_time;
      if (needsStepUp(authTime, Date.now() / 1000)) step = { kind: "step-up" };
      else await enroll();
    });

  function stepUpWithPassword(event: SubmitEvent) {
    event.preventDefault();
    const secret = password;
    password = "";
    return work(async () => {
      try {
        await konklav.tokens("POST", "/step-up", { password: secret });
      } catch (e) {
        if (e instanceof KonklavError && e.code === "INVALID_CREDENTIALS") throw new Error("That password isn't right.");
        throw e;
      }
      await enroll();
    });
  }

  const stepUpWithPasskey = () =>
    work(async () => {
      const { ceremony, options } = await konklav.call<{ ceremony: string; options: RequestOptionsJson }>(
        "POST",
        "/step-up/passkey/options",
        {},
      );
      const credential = await getAssertion(options);
      if (!credential) return;
      await konklav.tokens("POST", "/step-up", { ceremony, passkey: credential });
      await enroll();
    });

  function activate(event: SubmitEvent) {
    event.preventDefault();
    if (step.kind !== "enroll") return;
    const id = step.enrollment.factor_id;
    return work(async () => {
      try {
        await konklav.call("POST", `/mfa/${encodeURIComponent(id)}/activate`, { code: code.trim() });
      } catch (e) {
        if (e instanceof KonklavError && e.code === "INVALID_CREDENTIALS")
          throw new Error("That code isn't right. Check the app's clock and try the newest code.");
        throw e;
      }
      code = "";
      onDone("Your authenticator app is set up. Use a code from it whenever you're asked for a second factor.");
    });
  }

  /** Leaves, removing a factor that was enrolled but never activated. */
  async function cancel() {
    if (step.kind === "enroll") {
      const id = step.enrollment.factor_id;
      busy = true;
      try {
        await konklav.call("DELETE", `/mfa/${encodeURIComponent(id)}`);
      } catch {
        // Left inactive: it completes nothing, and the person can remove it later.
      } finally {
        busy = false;
      }
    }
    onDone();
  }

  onMount(() => {
    work(async () => {
      const factors = await konklav.call<Factor[]>("GET", "/mfa");
      apps = factors.filter((f) => f.kind === "totp" && f.active).length;
    });
  });
</script>

<h1>{title}</h1>

{#if error}
  <p class="error" role="alert">{error}</p>
{/if}

{#if step.kind === "intro"}
  <p>Set up an authenticator app</p>
  <p class="muted">
    {#if apps > 0}
      You have {apps === 1 ? "an authenticator app" : `${apps} authenticator apps`} set up already. You can add another,
      such as one on a second device.
    {:else}
      An app such as 1Password, Google Authenticator or Authy gives you codes that prove it's you when a second factor is asked for.
    {/if}
  </p>
  <div class="stack">
    <button type="button" disabled={busy} onclick={begin}>Set up an authenticator app</button>
  </div>
{:else if step.kind === "step-up"}
  <p class="muted">Confirm it's you before changing how you sign in.</p>
  <form onsubmit={stepUpWithPassword}>
    <label>
      Password
      <!-- svelte-ignore a11y_autofocus -->
      <input name="password" type="password" autocomplete="current-password" required autofocus bind:value={password} />
    </label>
    <button type="submit" disabled={busy || limit.active}>Continue</button>
  </form>
  {#if passkeys}
    <div class="divider">or</div>
    <div class="stack">
      <button type="button" class="secondary" disabled={busy || limit.active} onclick={stepUpWithPasskey}>Use a passkey</button>
    </div>
  {/if}
{:else}
  <p class="muted">
    Scan this QR code with your authenticator app, or type in the key below. On a phone, open the link instead. Then
    enter the code the app shows.
  </p>
  <Qr value={step.enrollment.uri} />
  <code class="secret">{grouped(step.enrollment.secret)}</code>
  <p><a href={step.enrollment.uri}>Open in an authenticator app</a></p>
  <form onsubmit={activate}>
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
    <button type="submit" disabled={busy || limit.active}>Turn on</button>
  </form>
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={cancel}>Back</button>
</div>
