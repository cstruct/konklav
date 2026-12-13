import { describe, expect, it } from "vitest";

import { changePassword, signOutOthers, type Caller } from "./account";

/** A `Konklav` that records its calls and answers `{}`. */
function recorder(): Caller & { calls: [string, string, unknown][] } {
  const calls: [string, string, unknown][] = [];
  return {
    calls,
    call: async <T>(method: string, path: string, body?: unknown) => {
      calls.push([method, path, body]);
      return {} as T;
    },
  };
}

// r[verify oidc.provider.login-page.password-change]
describe("changePassword", () => {
  it("sends the current and new passwords and says the others were signed out", async () => {
    const konklav = recorder();
    const notice = await changePassword(konklav, "old secret", "new secret");
    expect(konklav.calls).toEqual([["POST", "/password/change", { current: "old secret", new: "new secret" }]]);
    expect(notice).toMatch(/signed out everywhere else/);
  });
});

// r[verify oidc.provider.login-page.sign-out-others]
describe("signOutOthers", () => {
  it("ends the other sessions", async () => {
    const konklav = recorder();
    const notice = await signOutOthers(konklav);
    expect(konklav.calls).toEqual([["POST", "/sign-out/others", undefined]]);
    expect(notice).toMatch(/signed out everywhere else/);
  });
});
