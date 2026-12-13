<script lang="ts">
  // Changes the password of the person signed in
  // (`r[oidc.provider.login-page.password-change]`): the current one, and
  // the new one typed twice. Proving the current password is the step-up,
  // so no recent sign-in is needed.

  import { MIN_PASSWORD_LENGTH, newPasswordProblem } from "./lib/flow";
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

  function submit(event: SubmitEvent) {
    event.preventDefault();
    problem = newPasswordProblem(password, repeated);
    if (problem) return;
    onSubmit(current, password);
    current = "";
    password = "";
    repeated = "";
  }
</script>

<h1>{title}</h1>
<p>Change your password</p>
<p class="muted">This signs you out everywhere else.</p>

{#if problem ?? message}
  <p class="error" role="alert">{problem ?? message}</p>
{/if}

<form onsubmit={submit}>
  <label>
    Current password
    <!-- svelte-ignore a11y_autofocus -->
    <input name="current" type="password" autocomplete="current-password" required autofocus bind:value={current} />
  </label>
  <label>
    New password
    <input
      name="password"
      type="password"
      autocomplete="new-password"
      minlength={MIN_PASSWORD_LENGTH}
      required
      bind:value={password}
    />
  </label>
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
  <button type="submit" disabled={busy || limit.active}>Change password</button>
</form>

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onBack}>Back</button>
</div>
