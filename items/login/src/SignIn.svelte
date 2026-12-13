<script lang="ts">
  import PasswordInput from "./PasswordInput.svelte";
  import { t } from "./lib/i18n";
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
    /** Offers sign-in with an emailed link, when the deployment delivers them. */
    onEmailLink?: () => void;
    /** Offers sign-in with a code by SMS, when the deployment delivers them. */
    onPhone?: () => void;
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
    onEmailLink,
    onPhone,
  }: Props = $props();

  // svelte-ignore state_referenced_locally
  let identifier = $state(request?.login_hint ?? "");
  let password = $state("");
  let identifierField: HTMLInputElement | undefined = $state();
  let passwordField: HTMLInputElement | undefined = $state();

  const others = $derived(passkeys || settings.identity_providers.length > 0 || !!onEmailLink || !!onPhone);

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

  // After a failed sign-in, back to the field to fix: the password, which
  // was cleared, or the email address when there is none.
  $effect(() => {
    if (!message || busy) return;
    (identifier ? passwordField : identifierField)?.focus();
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

  function leaveFor(go?: () => void) {
    return () => {
      stopAutofill();
      go?.();
    };
  }
</script>

<h1>{settings.title}</h1>
{#if request}
  <p class="muted">{t("signIn.continueTo", { client: requester(request) })}</p>
{:else if purpose}
  <p class="muted">{purpose}</p>
{:else}
  <p class="muted">{t("signIn.intro")}</p>
{/if}

{#if message}
  <p class="error" id="sign-in-error" role="alert">{message}</p>
{/if}
{#if notice}
  <p class="notice" role="status">{notice}</p>
{/if}

<form onsubmit={submit}>
  <fieldset disabled={busy}>
    <label>
      {t("common.email")}
      <!-- svelte-ignore a11y_autofocus -->
      <input
        bind:this={identifierField}
        name="username"
        type="text"
        inputmode="email"
        autocomplete="username webauthn"
        autocapitalize="none"
        spellcheck="false"
        required
        autofocus={!identifier}
        aria-describedby={message ? "sign-in-error" : undefined}
        aria-invalid={message ? "true" : undefined}
        bind:value={identifier}
      />
    </label>
    <PasswordInput
      label={t("common.password")}
      name="password"
      autocomplete="current-password"
      autofocus={!!identifier}
      describedby={message ? "sign-in-error" : undefined}
      invalid={!!message}
      bind:value={password}
      bind:input={passwordField}
    />
    <button type="submit" disabled={limit.active}>{busy ? t("signIn.submitting") : t("signIn.submit")}</button>
    {#if onForgot}
      <button type="button" class="link" onclick={leaveFor(onForgot)}>{t("signIn.forgot")}</button>
    {/if}
  </fieldset>
</form>

{#if onSignUp}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={leaveFor(onSignUp)}>{t("signIn.newHere")}</button>
  </div>
{/if}

{#if others}
  <div class="divider">{t("common.or")}</div>
  <div class="stack">
    {#if passkeys}
      <button type="button" class="secondary" disabled={busy || limit.active} onclick={passkey}>
        {t("signIn.passkey")}
      </button>
    {/if}
    {#each settings.identity_providers as choice (choice.id)}
      <button type="button" class="secondary" disabled={busy} onclick={() => provider(choice)}>
        {t("signIn.provider", { provider: choice.name })}
      </button>
    {/each}
    {#if onEmailLink}
      <button type="button" class="secondary" disabled={busy} onclick={leaveFor(onEmailLink)}>
        {t("signIn.emailLink")}
      </button>
    {/if}
    {#if onPhone}
      <button type="button" class="secondary" disabled={busy} onclick={leaveFor(onPhone)}>
        {t("signIn.phoneCode")}
      </button>
    {/if}
  </div>
{/if}

{#if onCancel}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={onCancel}>{t("common.cancelAndGoBack")}</button>
  </div>
{/if}
