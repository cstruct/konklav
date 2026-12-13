// The deployment's branding (`r[oidc.provider.login-page.branding]`):
// an accent colour, a logo and a tab icon. Applied through the CSS object
// model and element attributes, never inline styles, which the page's
// Content-Security-Policy forbids.

import type { Settings } from "./settings";

/** `#rrggbb` to its channels, or null for anything else. */
function channels(color: string): [number, number, number] | null {
  const match = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(color);
  if (!match) return null;
  return [1, 2, 3].map((i) => parseInt(match[i]!, 16)) as [number, number, number];
}

/** WCAG relative luminance of an sRGB colour. */
function luminance([r, g, b]: [number, number, number]): number {
  const linear = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
}

/**
 * The text colour for buttons of `accent`: black or white, whichever
 * contrasts more. Null when `accent` isn't `#rrggbb`.
 */
// r[impl oidc.provider.login-page.branding]
export function textOn(accent: string): "#000000" | "#ffffff" | null {
  const rgb = channels(accent);
  if (!rgb) return null;
  const l = luminance(rgb);
  // Contrast with white is 1.05 / (l + 0.05); with black, (l + 0.05) / 0.05.
  return 1.05 / (l + 0.05) >= (l + 0.05) / 0.05 ? "#ffffff" : "#000000";
}

/** Applies the deployment's accent colour and tab icon to the document. */
// r[impl oidc.provider.login-page.branding]
export function applyBrand(settings: Settings, document: Document) {
  const accent = settings.accent_color;
  const text = accent ? textOn(accent) : null;
  if (accent && text) {
    const style = document.documentElement.style;
    style.setProperty("--accent", accent);
    style.setProperty("--focus", accent);
    style.setProperty("--accent-text", text);
  }
  if (settings.favicon) {
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (icon) icon.href = "brand/favicon";
  }
}
