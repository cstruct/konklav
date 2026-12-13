import { describe, expect, it } from "vitest";

import { linkFrom, withoutFragment } from "./links";

// As Konklav makes them: the challenge id, a dot, and the secret.
const TOKEN = "01a235e8-00a6-7038-bea3-7cc979c97e58.y4Vc8UUObE4EW1xvriS40botNv1UcSbzA7OxWku7Abw";

// r[verify oidc.provider.login-page.link-tokens]
describe("linkFrom", () => {
  it("takes a reset token from the fragment", () => {
    expect(linkFrom(`#reset=${TOKEN}`)).toEqual({ kind: "reset", token: TOKEN });
  });
  it("takes an invite token from the fragment", () => {
    expect(linkFrom(`#invite=${TOKEN}`)).toEqual({ kind: "invite", token: TOKEN });
  });
  it("has none without a fragment", () => {
    expect(linkFrom("")).toBeNull();
    expect(linkFrom("#")).toBeNull();
  });
  it("refuses what isn't a token", () => {
    expect(linkFrom("#invite=short")).toBeNull();
    expect(linkFrom(`#invite=${TOKEN}%3Cscript%3E`)).toBeNull();
    expect(linkFrom("#invite=y4Vc8UUObE4EW1xvriS40botNv1UcSbzA7OxWku7Abw")).toBeNull();
  });
});

// r[verify oidc.provider.login-page.link-tokens]
describe("withoutFragment", () => {
  it("keeps the path and the login request, and drops the token", () => {
    const page = new URL(`https://id.example/login/?login_request=abc#invite=${TOKEN}`);
    expect(withoutFragment(page)).toBe("/login/?login_request=abc");
  });
});

describe("sign-in links", () => {
  it("reads an emailed link's token", () => {
    const token = "0193a2f1-7c1e-7000-8000-000000000000.abcdefghijklmnopqrstuvwxyz012345";
    expect(linkFrom(`#email-link=${token}`)).toEqual({ kind: "email-link", token });
  });
});
