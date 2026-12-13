import { describe, expect, it } from "vitest";

import {
  changePassword,
  factorRemovalProblem,
  factorsRequired,
  registerPasskey,
  shownIdentity,
  signOutOthers,
  startLink,
  unlinked,
  type Caller,
  type OwnCredential,
  type OwnFactor,
} from "./account";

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

const credential = (kind: string, extra: Partial<OwnCredential> = {}): OwnCredential => ({
  id: `${kind}-id`,
  kind,
  created_at: "2026-12-01T10:00:00Z",
  mfa_factors_required: 0,
  ...extra,
});

describe("shownIdentity", () => {
  it("prefers a password's address, then an email link's, a provider's, a phone", () => {
    expect(
      shownIdentity([
        credential("phone_otp", { phone: "+46701234567" }),
        credential("password", { email: "ada@example.com" }),
      ]),
    ).toBe("ada@example.com");
    expect(shownIdentity([credential("phone_otp", { phone: "+46701234567" })])).toBe("+46701234567");
    expect(shownIdentity([credential("public_key")])).toBeNull();
  });
});

// r[verify oidc.provider.login-page.factors]
describe("factorRemovalProblem", () => {
  const factor = (id: string, active = true): OwnFactor => ({ id, kind: "totp", active, created_at: "" });

  it("refuses to leave fewer active factors than an account requires", () => {
    const factors = [factor("a"), factor("b")];
    const required = factorsRequired([credential("password", { mfa_factors_required: 2 })]);
    expect(required).toBe(2);
    expect(factorRemovalProblem(factors[0]!, factors, required)).toMatch(/needs 2 second factors/);
    expect(factorRemovalProblem(factors[0]!, factors, 1)).toBeNull();
  });
  it("says so for an account that needs one", () => {
    const only = [factor("a")];
    expect(factorRemovalProblem(only[0]!, only, 1)).toMatch(/needs a second factor/);
  });
  it("always lets a factor that was never turned on go", () => {
    const factors = [factor("a"), factor("b", false)];
    expect(factorRemovalProblem(factors[1]!, factors, 1)).toBeNull();
  });
});

// r[verify oidc.provider.login-page.passkeys]
describe("registerPasskey", () => {
  it("starts a ceremony under the name given and finishes it with the browser's passkey", async () => {
    const calls: [string, string, unknown][] = [];
    const konklav = {
      call: async <T>(method: string, path: string, body?: unknown) => {
        calls.push([method, path, body]);
        if (path === "/passkeys/registration/options") return { ceremony: "c1", options: { publicKey: {} } } as T;
        return { id: "p1", label: "Laptop", created_at: "" } as T;
      },
    };
    const added = await registerPasskey(konklav, "Laptop", async () => ({ id: "cred" }));
    expect(added?.id).toBe("p1");
    expect(calls).toEqual([
      ["POST", "/passkeys/registration/options", { label: "Laptop" }],
      ["POST", "/passkeys/registration", { ceremony: "c1", credential: { id: "cred" } }],
    ]);
  });
  it("finishes nothing when the person cancels", async () => {
    const konklav = recorder();
    const realCall = konklav.call;
    konklav.call = async <T>(method: string, path: string, body?: unknown) => {
      await realCall(method, path, body);
      return { ceremony: "c1", options: { publicKey: {} } } as T;
    };
    expect(await registerPasskey(konklav, "Laptop", async () => null)).toBeNull();
    expect(konklav.calls.map(([, path]) => path)).toEqual(["/passkeys/registration/options"]);
  });
});

// r[verify oidc.provider.login-page.provider-link]
describe("linking identity providers", () => {
  it("offers the providers not linked yet", () => {
    const providers = [
      { id: "github", name: "GitHub" },
      { id: "ops", name: "Ops" },
    ];
    expect(unlinked(providers, [credential("federated", { provider: "github" })])).toEqual([providers[1]]);
  });
  it("starts linking, returning to the page", async () => {
    const calls: [string, string, unknown][] = [];
    const konklav = {
      call: async <T>(method: string, path: string, body?: unknown) => {
        calls.push([method, path, body]);
        return { authorization_url: "https://github.example/authorize" } as T;
      },
    };
    expect(await startLink(konklav, "github", "https://id.example/login/")).toBe("https://github.example/authorize");
    expect(calls).toEqual([
      ["POST", "/credentials/oidc/github/link", { return_to: "https://id.example/login/" }],
    ]);
  });
});
