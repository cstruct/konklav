import { afterEach, describe, expect, it } from "vitest";

import { LANGUAGES, pickLanguage, t, useLanguage } from "./i18n";
import { en } from "./strings/en";

// r[verify oidc.provider.login-page.languages]
describe("pickLanguage", () => {
  it("takes the first preferred language the page has, by primary subtag", () => {
    expect(pickLanguage(["sv-SE", "en-US"])).toBe("sv");
    expect(pickLanguage(["de-DE", "SV"])).toBe("sv");
    expect(pickLanguage(["en-GB", "sv"])).toBe("en");
  });
  it("falls back to English", () => {
    expect(pickLanguage(["de", "fr-FR"])).toBe("en");
    expect(pickLanguage([])).toBe("en");
  });
});

describe("t", () => {
  afterEach(() => useLanguage("en"));

  it("fills in parameters", () => {
    expect(t("signIn.provider", { provider: "GitHub" })).toBe("Continue with GitHub");
  });
  it("speaks the language chosen", () => {
    useLanguage("sv");
    expect(t("signIn.submit")).toBe("Logga in");
  });
});

describe("every language", () => {
  const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

  for (const [language, strings] of Object.entries(LANGUAGES)) {
    it(`${language} has every text, with English's parameters`, () => {
      for (const key of Object.keys(en) as (keyof typeof en)[]) {
        expect(strings[key], `${language} ${key}`).toBeTruthy();
        expect(placeholders(strings[key]), `${language} ${key}`).toEqual(placeholders(en[key]));
      }
    });
  }
});
