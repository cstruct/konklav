<script lang="ts">
  // A new password, typed twice: for a password reset, for an emailed
  // invite's address, or for signing up with an invite.

  import { MIN_PASSWORD_LENGTH, newPasswordProblem } from "./lib/flow";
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
    back = "Back",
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
  {#if askIdentifier}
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
  {/if}
  <label>
    {once ? "Password" : "New password"}
    <!-- svelte-ignore a11y_autofocus -->
    <input
      name="password"
      type="password"
      autocomplete={once ? "current-password" : "new-password"}
      minlength={MIN_PASSWORD_LENGTH}
      required
      autofocus={!askIdentifier}
      bind:value={password}
    />
  </label>
  {#if !once}
    <label>
      Repeat it
      <input
        name="repeated"
        type="password"
        autocomplete="new-password"
        minlength={MIN_PASSWORD_LENGTH}
        required
        bind:value={repeated}
      />
    </label>
  {/if}
  <button type="submit" disabled={busy || limit.active}>{label}</button>
</form>

{#if onBack}
  <div class="footer">
    <button type="button" class="link" disabled={busy} onclick={onBack}>{back}</button>
  </div>
{/if}
