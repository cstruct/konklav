<script lang="ts">
  import { claimsOf } from "./lib/api";

  interface Props {
    title: string;
    token: string;
    busy: boolean;
    notice?: string;
    message?: string;
    onTotp: () => void;
    onChangePassword: () => void;
    onSignOutOthers: () => void;
    onSignOut: () => void;
  }

  let { title, token, busy, notice, message, onTotp, onChangePassword, onSignOutOthers, onSignOut }: Props =
    $props();

  const claims = $derived(claimsOf(token));
  /** Asking before ending the person's other sessions. */
  let confirming = $state(false);

  function signOutOthers() {
    confirming = false;
    onSignOutOthers();
  }
</script>

<h1>{title}</h1>
{#if message}
  <p class="error" role="alert">{message}</p>
{/if}
{#if notice}
  <p class="notice" role="status">{notice}</p>
{/if}
<p>You're signed in.</p>
<p class="muted">Subject <code>{claims.sub ?? "unknown"}</code></p>
<p class="muted">
  Applications that sign in through this page use this sign-in until you sign out. Signing out ends it
  for all of them.
</p>
{#if confirming}
  <p>
    Sign out on every other device and browser? Apps that signed in on their own, such as a command line tool, are
    signed out too. You stay signed in here.
  </p>
  <div class="stack">
    <button type="button" disabled={busy} onclick={signOutOthers}>Sign out everywhere else</button>
    <button type="button" class="secondary" disabled={busy} onclick={() => (confirming = false)}>Cancel</button>
  </div>
{:else}
  <div class="stack">
    <button type="button" class="secondary" disabled={busy} onclick={onChangePassword}>Change password</button>
    <button type="button" class="secondary" disabled={busy} onclick={onTotp}>Set up an authenticator app</button>
    <button type="button" class="secondary" disabled={busy} onclick={() => (confirming = true)}>
      Sign out everywhere else
    </button>
    <button type="button" class="secondary" disabled={busy} onclick={onSignOut}>Sign out</button>
  </div>
{/if}
