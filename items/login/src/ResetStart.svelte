<script lang="ts">
  // Asks for a password reset link (`r[oidc.provider.login-page.password-reset]`).
  // Konklav accepts every address, so the answer is the same either way.

  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    busy: boolean;
    sent: boolean;
    message?: string;
    onSend: (identifier: string) => void;
    onBack: () => void;
  }

  let { title, busy, sent, message, onSend, onBack }: Props = $props();

  let identifier = $state("");

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onSend(identifier.trim());
  }
</script>

<h1>{title}</h1>
{#if sent}
  <p role="status">{t("reset.sent")}</p>
  <p class="muted">{t("reset.sentHint")}</p>
{:else}
  <p class="muted">{t("reset.intro")}</p>
  {#if message}
    <p class="error" id="reset-error" role="alert">{message}</p>
  {/if}
  <form onsubmit={submit}>
    <fieldset disabled={busy}>
      <label>
        {t("common.email")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="username"
          type="text"
          inputmode="email"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          required
          autofocus
          aria-describedby={message ? "reset-error" : undefined}
          bind:value={identifier}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("reset.send")}</button>
    </fieldset>
  </form>
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>{t("backToSignIn")}</button>
</div>
