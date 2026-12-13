<script lang="ts">
  // Signs in with a code sent by SMS
  // (`r[oidc.provider.login-page.passwordless]`). Konklav accepts every
  // number, so the answer is the same either way.

  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    busy: boolean;
    /** The number a code was sent to, once one was. */
    sentTo: string | null;
    message?: string;
    onSend: (phone: string) => void;
    onCode: (phone: string, code: string) => void;
    onBack: () => void;
  }

  let { title, busy, sentTo, message, onSend, onCode, onBack }: Props = $props();

  // svelte-ignore state_referenced_locally
  let phone = $state(sentTo ?? "");
  let code = $state("");
  let codeField: HTMLInputElement | undefined = $state();

  function send(event: SubmitEvent) {
    event.preventDefault();
    onSend(phone.trim());
  }

  function submitCode(event: SubmitEvent) {
    event.preventDefault();
    if (sentTo) onCode(sentTo, code.trim());
    code = "";
  }

  $effect(() => {
    if (message && sentTo) codeField?.focus();
  });
</script>

<h1>{title}</h1>
{#if message}
  <p class="error" id="phone-error" role="alert">{message}</p>
{/if}
{#if sentTo}
  <p class="muted" role="status">{t("phone.sent")}</p>
  <form onsubmit={submitCode}>
    <fieldset disabled={busy}>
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
          aria-describedby={message ? "phone-error" : undefined}
          aria-invalid={message ? "true" : undefined}
          bind:value={code}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("signIn.submit")}</button>
    </fieldset>
  </form>
  <div class="stack">
    <button type="button" class="secondary" disabled={busy || limit.active} onclick={() => onSend(sentTo)}>
      {t("phone.resend")}
    </button>
  </div>
{:else}
  <p class="muted">{t("phone.intro")}</p>
  <form onsubmit={send}>
    <fieldset disabled={busy}>
      <label>
        {t("phone.number")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="phone"
          type="tel"
          autocomplete="tel"
          placeholder="+46 70 123 45 67"
          required
          autofocus
          aria-describedby={message ? "phone-error" : undefined}
          bind:value={phone}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("phone.send")}</button>
    </fieldset>
  </form>
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>{t("backToSignIn")}</button>
</div>
