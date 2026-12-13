<script lang="ts">
  // Asks for a password reset link (`r[oidc.provider.login-page.password-reset]`).
  // Konklav accepts every address, so the answer is the same either way.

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
  <p>If there's an account with that email address, we've sent it a link to reset the password.</p>
  <p class="muted">The link works once and expires soon. Open it on this device to choose a new password.</p>
{:else}
  <p class="muted">Enter your email address and we'll send you a link to reset your password.</p>
  {#if message}
    <p class="error" role="alert">{message}</p>
  {/if}
  <form onsubmit={submit}>
    <label>
      Email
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
        bind:value={identifier}
      />
    </label>
    <button type="submit" disabled={busy || limit.active}>Send reset link</button>
  </form>
{/if}

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>Back to sign in</button>
</div>
