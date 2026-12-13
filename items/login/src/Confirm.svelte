<script lang="ts">
  // Asks before a native app on this computer, such as the operator CLI,
  // gets a session of its own (`r[session.native-handoff.confirm]`).

  import { t } from "./lib/i18n";

  interface Props {
    title: string;
    app: string;
    busy: boolean;
    onAllow: () => void;
    onCancel: () => void;
  }

  let { title, app, busy, onAllow, onCancel }: Props = $props();
</script>

<h1>{title}</h1>
<p>{t("confirm.ask", { app })}</p>
<p class="muted">{t("confirm.explain")}</p>
<div class="stack">
  <button type="button" disabled={busy} onclick={onAllow}>{t("confirm.allow", { app })}</button>
  <button type="button" class="secondary" disabled={busy} onclick={onCancel}>{t("common.cancel")}</button>
</div>
