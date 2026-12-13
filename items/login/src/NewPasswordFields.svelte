<script lang="ts">
  // A new password typed twice, saying as the person types whether it is
  // long enough and whether the two match, rather than only on submit.

  import PasswordInput from "./PasswordInput.svelte";
  import { MIN_PASSWORD_LENGTH, passwordFeedback } from "./lib/flow";
  import { t } from "./lib/i18n";

  interface Props {
    password: string;
    repeated: string;
    /** Asks for it once, as an existing account's may be. */
    once?: boolean;
    autofocus?: boolean;
  }

  let { password = $bindable(), repeated = $bindable(), once = false, autofocus = false }: Props = $props();

  const feedback = $derived(passwordFeedback(password, repeated));
</script>

<PasswordInput
  label={once ? t("common.password") : t("password.new")}
  name="password"
  autocomplete={once ? "current-password" : "new-password"}
  minlength={MIN_PASSWORD_LENGTH}
  {autofocus}
  describedby={once ? undefined : "password-hint"}
  bind:value={password}
/>
{#if !once}
  <p id="password-hint" class={feedback.longEnough ? "hint ok" : "hint"}>
    {t("password.hint", { count: MIN_PASSWORD_LENGTH })}
  </p>
  <PasswordInput
    label={t("password.repeat")}
    name="repeated"
    autocomplete="new-password"
    minlength={MIN_PASSWORD_LENGTH}
    describedby={feedback.mismatch ? "password-mismatch" : undefined}
    invalid={feedback.mismatch}
    bind:value={repeated}
  />
  {#if feedback.mismatch}
    <p id="password-mismatch" class="hint bad">{t("error.passwordsDiffer")}</p>
  {/if}
{/if}
