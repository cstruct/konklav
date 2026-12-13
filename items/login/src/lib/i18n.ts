// The page's text in the person's language
// (`r[oidc.provider.login-page.languages]`). Each language is a table of
// the same keys as English (`strings/en.ts`), so a missing translation is
// a type error. `{name}` in a text is replaced by the parameter `name`.

import { en, type Strings } from "./strings/en";
import { sv } from "./strings/sv";

export type Key = keyof Strings;

/** The languages the page has, by their BCP 47 primary subtag. */
export const LANGUAGES = { en, sv } as const satisfies Record<string, Strings>;
export type Language = keyof typeof LANGUAGES;

let current: Language = "en";

/**
 * The first of the browser's preferred languages (`navigator.languages`)
 * that the page has, by primary subtag (`sv-SE` is `sv`); English
 * otherwise.
 */
// r[impl oidc.provider.login-page.languages]
export function pickLanguage(preferred: readonly string[]): Language {
  for (const tag of preferred) {
    const primary = tag.trim().toLowerCase().split("-")[0];
    if (primary && Object.hasOwn(LANGUAGES, primary)) return primary as Language;
  }
  return "en";
}

/** Shows the page's text in `language` from now on. */
export function useLanguage(language: Language) {
  current = language;
}

/** The language the page's text is in. */
export function language(): Language {
  return current;
}

/** The text for `key` in the current language, with `params` filled in. */
export function t(key: Key, params: Record<string, string | number> = {}): string {
  const text: string = LANGUAGES[current][key] ?? en[key];
  return text.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.hasOwn(params, name) ? String(params[name]) : whole,
  );
}

/** A date and time as people read them in the current language. */
export function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(current, { dateStyle: "medium", timeStyle: "short" }).format(date);
}
