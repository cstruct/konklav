<script lang="ts">
  // Sets up an authenticator app (`r[oidc.provider.login-page.totp]`):
  // enrolls an inactive TOTP factor, shows its seed, and activates it with a
  // code from the app. Changing factors needs a recent sign-in, so an older
  // one proves the password or a passkey again first.

  import { onMount } from "svelte";

  import Qr from "./Qr.svelte";
  import StepUp from "./StepUp.svelte";
  import { activateFactor, type OwnFactor } from "./lib/account";
  import { KonklavError, claimsOf, type Konklav } from "./lib/api";
  import { errorText, groupedSecret, needsStepUp } from "./lib/flow";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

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

  type Step = { kind: "loading" } | { kind: "intro" } | { kind: "step-up" } | { kind: "enroll"; enrollment: Enrollment };

  let step: Step = $state({ kind: "loading" });
  let apps = $state(0);
  let busy = $state(false);
  let error: string | null = $state(null);
  let code = $state("");
  let steppedUp = false;

  async function work(task: () => Promise<void>) {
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

  async function enroll() {
    try {
      const enrollment = await konklav.call<Enrollment>("POST", "/mfa/totp");
      step = { kind: "enroll", enrollment };
    } catch (e) {
      // The sign-in is older than Konklav allows for changing factors.
      if (e instanceof KonklavError && e.code === "FORBIDDEN" && !steppedUp) {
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

  const afterStepUp = () => {
    steppedUp = true;
    return work(enroll);
  };

  function activate(event: SubmitEvent) {
    event.preventDefault();
    if (step.kind !== "enroll") return;
    const id = step.enrollment.factor_id;
    return work(async () => {
      try {
        await activateFactor(konklav, id, code);
      } catch (e) {
        if (e instanceof KonklavError && e.code === "INVALID_CREDENTIALS") throw new Error(t("error.totpWrong"));
        throw e;
      }
      code = "";
      onDone(t("totp.done"));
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
      try {
        const factors = await konklav.call<OwnFactor[]>("GET", "/mfa");
        apps = factors.filter((f) => f.kind === "totp" && f.active).length;
      } finally {
        step = { kind: "intro" };
      }
    });
  });
</script>

<h1>{title}</h1>
<p>{t("totp.title")}</p>

{#if error}
  <p class="error" id="totp-error" role="alert">{error}</p>
{/if}

{#if step.kind === "loading"}
  <p class="muted">{t("mfa.loading")}</p>
{:else if step.kind === "intro"}
  <p class="muted">
    {#if apps === 1}
      {t("totp.haveOne")}
    {:else if apps > 1}
      {t("totp.haveMany", { count: apps })}
    {:else}
      {t("totp.about")}
    {/if}
  </p>
  <div class="stack">
    <button type="button" disabled={busy} onclick={begin}>{t("totp.title")}</button>
  </div>
{:else if step.kind === "step-up"}
  <StepUp {konklav} {passkeys} onDone={afterStepUp} onCancel={() => onDone()} />
{:else}
  <p class="muted">{t("totp.scan")}</p>
  <Qr value={step.enrollment.uri} />
  <code class="secret">{groupedSecret(step.enrollment.secret)}</code>
  <p><a href={step.enrollment.uri}>{t("totp.open")}</a></p>
  <form onsubmit={activate}>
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
          aria-describedby={error ? "totp-error" : undefined}
          aria-invalid={error ? "true" : undefined}
          bind:value={code}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("totp.turnOn")}</button>
    </fieldset>
  </form>
{/if}

{#if step.kind !== "step-up"}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={cancel}>{t("common.back")}</button>
  </div>
{/if}
