<script lang="ts">
  // A new password, typed twice: for a password reset, for an emailed
  // invite's address, or for signing up with an invite.

  import NewPasswordFields from "./NewPasswordFields.svelte";
  import { newPasswordProblem } from "./lib/flow";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    intro: string;
    /** Asks for the login identifier too, as signing up does. */
    identifier?: boolean;
    /** Asks for the password once, as an existing account's may be. */
    once?: boolean;
    submit: string;
    busy: boolean;
    message?: string;
    onSubmit: (password: string, identifier: string) => void;
    onBack?: () => void;
    back?: string;
  }

  let {
    title,
    intro,
    identifier: askIdentifier = false,
    once = false,
    submit: label,
    busy,
    message,
    onSubmit,
    onBack,
    back,
  }: Props = $props();

  let identifier = $state("");
  let password = $state("");
  let repeated = $state("");
  let problem: string | null = $state(null);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    problem = newPasswordProblem(password, once ? password : repeated);
    if (problem) return;
    onSubmit(password, identifier.trim());
    password = "";
    repeated = "";
  }
</script>

<h1>{title}</h1>
<p class="muted">{intro}</p>

{#if problem ?? message}
  <p class="error" role="alert">{problem ?? message}</p>
{/if}

<form onsubmit={submit}>
  <fieldset disabled={busy}>
    {#if askIdentifier}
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
          bind:value={identifier}
        />
      </label>
    {/if}
    <NewPasswordFields bind:password bind:repeated {once} autofocus={!askIdentifier} />
    <button type="submit" disabled={limit.active}>{label}</button>
  </fieldset>
</form>

{#if onBack}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={onBack}>{back ?? t("common.back")}</button>
  </div>
{/if}
