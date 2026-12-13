<script lang="ts">
  // Shown when the person signed in isn't a member of the tenant the client
  // asked for, and the server takes access requests.
  import type { AccessRequest } from "./lib/flow";
  import { t } from "./lib/i18n";

  interface Props {
    title: string;
    client: string;
    /** The person's latest request for the tenant, if any. */
    access: AccessRequest | null;
    busy: boolean;
    message?: string;
    onAsk: () => void;
    onCheck: () => void;
    onWithdraw: () => void;
    onSwitch: () => void;
    onCancel: () => void;
  }

  let { title, client, access, busy, message, onAsk, onCheck, onWithdraw, onSwitch, onCancel }: Props = $props();
</script>

<h1>{title}</h1>
{#if access?.state === "pending"}
  <p>{t("access.pending")}</p>
  <p class="muted">{t("access.pendingHint", { client })}</p>
{:else if access?.state === "denied"}
  <p>{t("access.denied")}</p>
{:else if access?.state === "approved"}
  <p>{t("access.approved")}</p>
{:else}
  <p>{t("access.none", { client })}</p>
  <p class="muted">{t("access.noneHint")}</p>
{/if}

{#if message}
  <p class="error" role="alert">{message}</p>
{/if}

<div class="stack">
  {#if access?.state === "pending" || access?.state === "approved"}
    <button type="button" disabled={busy} onclick={onCheck}>{t("common.continue")}</button>
    {#if access.state === "pending"}
      <button type="button" class="secondary" disabled={busy} onclick={onWithdraw}>{t("access.withdraw")}</button>
    {/if}
  {:else}
    <button type="button" disabled={busy} onclick={onAsk}>{t("access.request")}</button>
  {/if}
  <button type="button" class="secondary" disabled={busy} onclick={onSwitch}>{t("common.useAnotherAccount")}</button>
</div>

<div class="footer">
  <button type="button" class="link" disabled={busy} onclick={onCancel}>{t("common.cancelAndGoBack")}</button>
</div>
