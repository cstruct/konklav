<script lang="ts">
  // Asks for a sign-in link by email
  // (`r[oidc.provider.login-page.passwordless]`). Konklav accepts every
  // address, so the answer is the same either way.

  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    busy: boolean;
    sent: boolean;
    message?: string;
    onSend: (email: string) => void;
    onBack: () => void;
  }

  let { title, busy, sent, message, onSend, onBack }: Props = $props();

  let email = $state("");

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onSend(email.trim());
  }
</script>

<h1>{title}</h1>
{#if sent}
  <p role="status">{t("emailLink.sent")}</p>
  <p class="muted">{t("emailLink.sentHint")}</p>
{:else}
  <p class="muted">{t("emailLink.intro")}</p>
  {#if message}
    <p class="error" id="email-link-error" role="alert">{message}</p>
  {/if}
  <form onsubmit={submit}>
    <fieldset disabled={busy}>
      <label>
        {t("common.email")}
        <!-- svelte-ignore a11y_autofocus -->
        <input
          name="username"
          type="email"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          required
          autofocus
          aria-describedby={message ? "email-link-error" : undefined}
          bind:value={email}
        />
      </label>
      <button type="submit" disabled={limit.active}>{t("emailLink.send")}</button>
    </fieldset>
  </form>
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>{t("backToSignIn")}</button>
</div>
