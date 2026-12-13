<script lang="ts">
  // A password field with a button that shows what was typed, for people
  // who'd rather check it than type it twice.

  import { t } from "./lib/i18n";

  interface Props {
    label: string;
    name: string;
    autocomplete: "current-password" | "new-password";
    value: string;
    required?: boolean;
    autofocus?: boolean;
    minlength?: number;
    /** The id of what describes the field, such as an error or a hint. */
    describedby?: string;
    invalid?: boolean;
    /** The input, for moving focus to it. */
    input?: HTMLInputElement;
  }

  let {
    label,
    name,
    autocomplete,
    value = $bindable(),
    required = true,
    autofocus = false,
    minlength,
    describedby,
    invalid = false,
    input = $bindable(),
  }: Props = $props();

  let shown = $state(false);
</script>

<label>
  {label}
  <span class="password-field">
    <!-- svelte-ignore a11y_autofocus -->
    <input
      bind:this={input}
      {name}
      type={shown ? "text" : "password"}
      {autocomplete}
      autocapitalize="none"
      spellcheck="false"
      {required}
      {autofocus}
      {minlength}
      aria-describedby={describedby}
      aria-invalid={invalid ? "true" : undefined}
      bind:value
    />
    <button
      type="button"
      class="reveal"
      aria-pressed={shown}
      aria-label={shown ? t("common.hidePassword") : t("common.showPassword")}
      onclick={() => (shown = !shown)}>{shown ? t("common.hide") : t("common.show")}</button
    >
  </span>
</label>
