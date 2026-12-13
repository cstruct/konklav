<script lang="ts">
  // Asks the person to prove their password or a passkey again before
  // changing how they sign in, when their sign-in is older than Konklav
  // allows for that (`authn.mfa.management`, `authn.passkey.management`).

  import PasswordInput from "./PasswordInput.svelte";
  import { KonklavError, type Konklav } from "./lib/api";
  import { errorText } from "./lib/flow";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";
  import { getAssertion, type RequestOptionsJson } from "./lib/webauthn";

  interface Props {
    konklav: Konklav;
    passkeys: boolean;
    onDone: () => void;
    onCancel: () => void;
  }

  let { konklav, passkeys, onDone, onCancel }: Props = $props();

  let password = $state("");
  let busy = $state(false);
  let error: string | null = $state(null);
  let field: HTMLInputElement | undefined = $state();

  async function work(task: () => Promise<boolean>) {
    busy = true;
    error = null;
    try {
      if (await task()) onDone();
    } catch (e) {
      error =
        e instanceof KonklavError && e.code === "INVALID_CREDENTIALS" ? t("error.wrongPassword") : errorText(e);
      field?.focus();
    } finally {
      busy = false;
    }
  }

  function withPassword(event: SubmitEvent) {
    event.preventDefault();
    const secret = password;
    password = "";
    return work(async () => {
      await konklav.tokens("POST", "/step-up", { password: secret });
      return true;
    });
  }

  const withPasskey = () =>
    work(async () => {
      const { ceremony, options } = await konklav.call<{ ceremony: string; options: RequestOptionsJson }>(
        "POST",
        "/step-up/passkey/options",
        {},
      );
      const credential = await getAssertion(options);
      if (!credential) return false;
      await konklav.tokens("POST", "/step-up", { ceremony, passkey: credential });
      return true;
    });
</script>

<p class="muted">{t("stepUp.intro")}</p>
{#if error}
  <p class="error" id="step-up-error" role="alert">{error}</p>
{/if}
<form onsubmit={withPassword}>
  <fieldset disabled={busy}>
    <PasswordInput
      label={t("common.password")}
      name="password"
      autocomplete="current-password"
      autofocus
      describedby={error ? "step-up-error" : undefined}
      invalid={!!error}
      bind:value={password}
      bind:input={field}
    />
    <button type="submit" disabled={limit.active}>{t("common.continue")}</button>
  </fieldset>
</form>
{#if passkeys}
  <div class="divider">{t("common.or")}</div>
  <div class="stack">
    <button type="button" class="secondary" disabled={busy || limit.active} onclick={withPasskey}>
      {t("stepUp.passkey")}
    </button>
  </div>
{/if}
<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onCancel}>{t("common.cancel")}</button>
</div>
