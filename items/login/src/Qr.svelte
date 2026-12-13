<script lang="ts">
  // A QR code of an authenticator app's `otpauth://` address, to scan instead
  // of typing the key. Dark on light whatever the page's theme, since some
  // scanners can't read an inverted code.

  import { t } from "./lib/i18n";
  import { encodeQr, qrPath } from "./lib/qr";

  interface Props {
    value: string;
  }

  let { value }: Props = $props();

  /** Light modules around the code, which scanners need to find it. */
  const margin = 4;

  const modules = $derived(encodeQr(value));
  const size = $derived(modules.length + margin * 2);
  const path = $derived(qrPath(modules, margin));
</script>

<svg
  class="qr"
  viewBox="0 0 {size} {size}"
  shape-rendering="crispEdges"
  role="img"
  aria-label={t("totp.qr")}
>
  <rect width={size} height={size} fill="#fff" />
  <path d={path} fill="#000" />
</svg>
