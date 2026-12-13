<script lang="ts">
  // Changes the password of the person signed in
  // (`r[oidc.provider.login-page.password-change]`): the current one, and
  // the new one typed twice. Proving the current password is the step-up,
  // so no recent sign-in is needed.

  import NewPasswordFields from "./NewPasswordFields.svelte";
  import PasswordInput from "./PasswordInput.svelte";
  import { newPasswordProblem } from "./lib/flow";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    busy: boolean;
    message?: string;
    onSubmit: (current: string, password: string) => void;
    onBack: () => void;
  }

  let { title, busy, message, onSubmit, onBack }: Props = $props();

  let current = $state("");
  let password = $state("");
  let repeated = $state("");
  let problem: string | null = $state(null);
  let currentField: HTMLInputElement | undefined = $state();

  function submit(event: SubmitEvent) {
    event.preventDefault();
    problem = newPasswordProblem(password, repeated);
    if (problem) return;
    onSubmit(current, password);
    current = "";
    password = "";
    repeated = "";
  }

  // A refused change usually means the current password was wrong.
  $effect(() => {
    if (message) currentField?.focus();
  });
</script>

<h1>{title}</h1>
<p>{t("account.changePassword")}</p>
<p class="muted">{t("account.changeIntro")}</p>

{#if problem ?? message}
  <p class="error" id="change-error" role="alert">{problem ?? message}</p>
{/if}

<form onsubmit={submit}>
  <fieldset disabled={busy}>
    <PasswordInput
      label={t("password.current")}
      name="current"
      autocomplete="current-password"
      autofocus
      describedby={message ? "change-error" : undefined}
      invalid={!!message}
      bind:value={current}
      bind:input={currentField}
    />
    <NewPasswordFields bind:password bind:repeated />
    <button type="submit" disabled={limit.active}>{t("account.changePassword")}</button>
  </fieldset>
</form>

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>{t("common.back")}</button>
</div>
