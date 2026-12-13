<script lang="ts">
  // A link-only invite, opened by someone already signed in: redeem it as
  // them, or sign in as someone else (`r[oidc.provider.login-page.invites]`).

  import { claimsOf } from "./lib/api";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    token: string;
    busy: boolean;
    message?: string;
    onAccept: () => void;
    onSwitch: () => void;
  }

  let { title, token, busy, message, onAccept, onSwitch }: Props = $props();

  const claims = $derived(claimsOf(token));
</script>

<h1>{title}</h1>
<p>You've been invited.</p>
<p class="muted">You're signed in as <code>{claims.sub ?? "unknown"}</code>. Accept the invite for this account?</p>
{#if message}
  <p class="error" role="alert">{message}</p>
{/if}
<div class="stack">
  <button type="button" disabled={busy || limit.active} onclick={onAccept}>Accept invite</button>
  <button type="button" class="secondary" disabled={busy} onclick={onSwitch}>Use another account</button>
</div>
