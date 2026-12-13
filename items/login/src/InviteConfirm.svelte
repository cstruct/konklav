<script lang="ts">
  // A link-only invite, opened by someone already signed in: redeem it as
  // them, or sign in as someone else (`r[oidc.provider.login-page.invites]`).

  import { onMount } from "svelte";

  import { shownIdentity, type OwnCredential } from "./lib/account";
  import { claimsOf, type Konklav } from "./lib/api";
  import { t } from "./lib/i18n";
  import { limit } from "./lib/limit.svelte";

  interface Props {
    title: string;
    konklav: Konklav;
    busy: boolean;
    message?: string;
    onAccept: () => void;
    onSwitch: () => void;
  }

  let { title, konklav, busy, message, onAccept, onSwitch }: Props = $props();

  let who: string | null = $state(null);
  const subject = $derived(claimsOf(konklav.accessToken ?? "").sub ?? "");

  onMount(async () => {
    try {
      who = shownIdentity(await konklav.call<OwnCredential[]>("GET", "/credentials"));
    } catch {
      // The account id says whom, if less readably.
    }
  });
</script>

<h1>{title}</h1>
<p>{t("invite.invited")}</p>
<p class="muted">{t("invite.signedInAs", { who: who ?? subject })}</p>
{#if message}
  <p class="error" role="alert">{message}</p>
{/if}
<div class="stack">
  <button type="button" disabled={busy || limit.active} onclick={onAccept}>{t("invite.accept")}</button>
  <button type="button" class="secondary" disabled={busy} onclick={onSwitch}>{t("common.useAnotherAccount")}</button>
</div>
