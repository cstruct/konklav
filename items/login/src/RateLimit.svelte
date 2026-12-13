<script lang="ts">
  // How long until Konklav takes attempts again, after it answered
  // `RATE_LIMITED` (`r[oidc.provider.login-page.errors]`). The views keep
  // their retry buttons disabled until then.

  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";
  import { formatWait, roughWait } from "./lib/wait";
</script>

{#if limit.active}
  <!-- The ticking clock is for the eye; screen readers get a sentence that
       changes once a minute, not every second. -->
  <p class="muted">
    <span aria-hidden="true">{t("limit.wait", { time: formatWait(limit.remaining) })}</span>
    <span class="visually-hidden" role="status">{t("limit.wait", { time: roughWait(limit.remaining) })}</span>
  </p>
{/if}
