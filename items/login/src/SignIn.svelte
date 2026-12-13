<script lang="ts">
  import { limit } from "./lib/limit.svelte";
  import { requester, type LoginRequest } from "./lib/login-request";
  import type { IdentityProvider, Settings } from "./lib/settings";

  interface Props {
    settings: Settings;
    request: LoginRequest | null;
    busy: boolean;
    message?: string;
    /** A note that isn't an error, such as a password just changed. */
    notice?: string;
    /** What signing in is for, when it isn't a login request, such as an invite. */
    purpose?: string;
    passkeys: boolean;
    onPassword: (identifier: string, password: string) => void;
    onPasskey: () => void;
    /**
     * Offers passkeys in the email field's autofill until the signal
     * aborts, which it does before any other sign-in starts.
     */
    onAutofill?: (signal: AbortSignal) => void;
    onProvider: (provider: IdentityProvider) => void;
    onCancel?: () => void;
    /** Offers a password reset link, when the deployment delivers them. */
    onForgot?: () => void;
    /** Offers to create an account instead, as an invite may allow. */
    onSignUp?: () => void;
  }

  let {
    settings,
    request,
    busy,
    message,
    notice,
    purpose,
    passkeys,
    onPassword,
    onPasskey,
    onAutofill,
    onProvider,
    onCancel,
    onForgot,
    onSignUp,
  }: Props = $props();

  // svelte-ignore state_referenced_locally
  let identifier = $state(request?.login_hint ?? "");
  let password = $state("");

  const others = $derived(passkeys || settings.identity_providers.length > 0);

  // r[impl oidc.provider.login-page.passkey-autofill]
  // Autofill is offered while nothing else is under way, and withdrawn
  // before anything else starts.
  let autofill: AbortController | null = null;
  $effect(() => {
    if (busy || !onAutofill) return;
    const controller = new AbortController();
    autofill = controller;
    onAutofill(controller.signal);
    return () => controller.abort();
  });

  function stopAutofill() {
    autofill?.abort();
    autofill = null;
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    stopAutofill();
    onPassword(identifier.trim(), password);
    password = "";
  }

  function passkey() {
    stopAutofill();
    onPasskey();
  }

  function provider(chosen: IdentityProvider) {
    stopAutofill();
    onProvider(chosen);
  }
</script>

<h1>{settings.title}</h1>
{#if request}
  <p class="muted">to continue to <strong>{requester(request)}</strong></p>
{:else if purpose}
  <p class="muted">{purpose}</p>
{:else}
  <p class="muted">Sign in to your account.</p>
{/if}

{#if message}
  <p class="error" role="alert">{message}</p>
{/if}
{#if notice}
  <p class="notice" role="status">{notice}</p>
{/if}

<form onsubmit={submit}>
  <label>
    Email
    <!-- svelte-ignore a11y_autofocus -->
    <input
      name="username"
      type="text"
      inputmode="email"
      autocomplete="username webauthn"
      autocapitalize="none"
      spellcheck="false"
      required
      autofocus={!identifier}
      bind:value={identifier}
    />
  </label>
  <label>
    Password
    <!-- svelte-ignore a11y_autofocus -->
    <input
      name="password"
      type="password"
      autocomplete="current-password"
      required
      autofocus={!!identifier}
      bind:value={password}
    />
  </label>
  <button type="submit" disabled={busy || limit.active}>Sign in</button>
  {#if onForgot}
    <button type="button" class="link" disabled={busy} onclick={onForgot}>Forgot your password?</button>
  {/if}
</form>

{#if onSignUp}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={onSignUp}>New here? Create an account</button>
  </div>
{/if}

{#if others}
  <div class="divider">or</div>
  <div class="stack">
    {#if passkeys}
      <button type="button" class="secondary" disabled={busy || limit.active} onclick={passkey}>Sign in with a passkey</button>
    {/if}
    {#each settings.identity_providers as choice (choice.id)}
      <button type="button" class="secondary" disabled={busy} onclick={() => provider(choice)}>
        Continue with {choice.name}
      </button>
    {/each}
  </div>
{/if}

{#if onCancel}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={onCancel}>Cancel and go back</button>
  </div>
{/if}
