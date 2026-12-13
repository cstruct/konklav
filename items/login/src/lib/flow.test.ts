import { describe, expect, it } from "vitest";

import {
  accessRequestPath,
  afterNoAccess,
  afterRefusedAccept,
  codeText,
  emailLinkError,
  errorText,
  federationError,
  groupedSecret,
  inviteError,
  inviteStep,
  needsConfirmation,
  needsStepUp,
  newPasswordProblem,
  normalizePhone,
  passwordChangeError,
  passwordFeedback,
  phoneCodeError,
  resetError,
  setsUpFactor,
  shouldRestore,
  start,
  tenantToEnter,
  type InvitePreview,
} from "./flow";
import { path, requestId, requester, type LoginRequest } from "./login-request";
import { KonklavError, apiBase, retryAfterSeconds } from "./api";
import { decode, encode } from "./base64url";

const request = (prompt?: string, extra: Partial<LoginRequest> = {}): LoginRequest => ({
  client_id: "kubernetes",
  scopes: ["openid"],
  prompt: prompt ?? null,
  ...extra,
});

describe("requestId", () => {
  it("takes an id", () => {
    expect(requestId("?login_request=0193a2f1-7c1e-7000-8000-000000000000")).toEqual({
      id: "0193a2f1-7c1e-7000-8000-000000000000",
      invalid: false,
    });
  });
  it("has none without the parameter", () => {
    expect(requestId("")).toEqual({ id: null, invalid: false });
  });
  it.each(["../../sign-out", "a/b", "a?b", "a#b", "", "a b", "..", "x".repeat(201)])(
    "refuses %j, which could aim calls elsewhere",
    (id) => {
      expect(requestId(`?login_request=${encodeURIComponent(id)}`)).toEqual({ id: null, invalid: true });
    },
  );
});

describe("start", () => {
  it("accepts at once when someone is signed in", () => {
    expect(start(request(), false, true)).toEqual({ kind: "accept" });
  });
  it("answers prompt=none with login_required when nobody is", () => {
    expect(start(request("none"), false, false)).toEqual({ kind: "reject", error: "login_required" });
  });
  it("asks for a sign-in otherwise", () => {
    expect(start(request(), false, false)).toEqual({ kind: "sign-in" });
    expect(start(request("login consent"), false, false)).toEqual({ kind: "sign-in" });
  });
  it("shows the account without a request", () => {
    expect(start(null, false, true)).toEqual({ kind: "account" });
    expect(start(null, false, false)).toEqual({ kind: "sign-in" });
  });
  it("says when the request is gone", () => {
    expect(start(null, true, true)).toEqual({ kind: "expired" });
  });
});

describe("prompt=login", () => {
  it("never reuses a sign-in", () => {
    expect(shouldRestore(request("login"))).toBe(false);
    expect(shouldRestore(request("consent"))).toBe(true);
    expect(shouldRestore(null)).toBe(true);
  });
});

describe("afterRefusedAccept", () => {
  it("shows nothing for prompt=none", () => {
    expect(afterRefusedAccept(request("none"))).toEqual({ kind: "reject", error: "login_required" });
  });
  it("asks for a new sign-in otherwise", () => {
    expect(afterRefusedAccept(request())).toEqual({ kind: "sign-in" });
  });
});

describe("tenantToEnter", () => {
  it("enters the requested tenant", () => {
    expect(tenantToEnter(request(undefined, { tenant: "t1" }), undefined)).toBe("t1");
    expect(tenantToEnter(request(undefined, { tenant: "t1" }), "t2")).toBe("t1");
  });
  it("stays where it is otherwise", () => {
    expect(tenantToEnter(request(undefined, { tenant: "t1" }), "t1")).toBeNull();
    expect(tenantToEnter(request(), "t1")).toBeNull();
    expect(tenantToEnter(null, undefined)).toBeNull();
  });
});

// r[verify oidc.provider.login-page.access-requests]
describe("afterNoAccess", () => {
  it("offers to request access when the server takes requests", () => {
    expect(afterNoAccess(request(undefined, { tenant: "t1" }), true)).toEqual({ kind: "ask" });
  });
  it("asks for another sign-in when it doesn't", () => {
    expect(afterNoAccess(request(undefined, { tenant: "t1" }), false)).toEqual({ kind: "sign-in" });
  });
  it("shows nothing for prompt=none", () => {
    expect(afterNoAccess(request("none", { tenant: "t1" }), true)).toEqual({ kind: "reject", error: "login_required" });
  });
  it("names the tenant in the path, escaped", () => {
    expect(accessRequestPath("root")).toBe("/tenants/root/access-request");
    expect(accessRequestPath("a/../b")).toBe("/tenants/a%2F..%2Fb/access-request");
  });
});

describe("apiBase", () => {
  it("is the page's parent", () => {
    expect(apiBase(new URL("https://id.example/login/?login_request=x")).href).toBe("https://id.example/");
    expect(apiBase(new URL("https://id.example/login/index.html")).href).toBe("https://id.example/");
  });
  it("keeps a proxy's prefix", () => {
    expect(apiBase(new URL("https://example.com/sso/login/")).href).toBe("https://example.com/sso/");
  });
});

describe("base64url", () => {
  it("round-trips without padding", () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0x00, 0x10]);
    expect(encode(bytes)).toBe("-_8AEA");
    expect([...decode("-_8AEA")]).toEqual([...bytes]);
  });
});

// r[verify session.native-handoff.confirm]
describe("native requests", () => {
  const native: LoginRequest = { kind: "native", app: "konklav-cli" };
  it("ask before accepting, even when signed in", () => {
    expect(start(native, false, true)).toEqual({ kind: "accept" });
    expect(needsConfirmation(native, false)).toBe(true);
    expect(needsConfirmation(native, true)).toBe(false);
  });
  it("don't ask for OIDC requests", () => {
    expect(needsConfirmation(request(), false)).toBe(false);
    expect(needsConfirmation({ kind: "oidc", client_id: "kubernetes" }, false)).toBe(false);
  });
  it("name the app", () => {
    expect(requester(native)).toBe("konklav-cli");
    expect(requester(request())).toBe("kubernetes");
  });
  it("have no tenant to enter", () => {
    expect(tenantToEnter(native, undefined)).toBeNull();
  });
});

// r[verify session.login-requests.paths]
describe("path", () => {
  it("uses the neutral login-request paths", () => {
    expect(path("0193a2f1-7c1e-7000-8000-000000000000")).toBe(
      "/login-requests/0193a2f1-7c1e-7000-8000-000000000000",
    );
  });
});

const preview = (extra: Partial<InvitePreview> = {}): InvitePreview => ({
  state: "pending",
  expires_at: "2026-12-31T00:00:00Z",
  link_only: true,
  sign_up: false,
  public_metadata: {},
  ...extra,
});

// r[verify oidc.provider.login-page.invites]
describe("inviteStep", () => {
  it("can't redeem an invite whose preview failed, or one already used", () => {
    expect(inviteStep(null, false)).toEqual({ kind: "unusable" });
    expect(inviteStep(preview({ state: "redeemed" }), true)).toEqual({ kind: "unusable" });
  });
  it("redeems a link-only invite as whoever is signed in, after asking", () => {
    expect(inviteStep(preview(), true)).toEqual({ kind: "confirm" });
  });
  it("signs in first otherwise, offering to sign up when the invite allows", () => {
    expect(inviteStep(preview(), false)).toEqual({ kind: "sign-in", signUp: false });
    expect(inviteStep(preview({ sign_up: true }), false)).toEqual({ kind: "sign-in", signUp: true });
  });
  it("redeems an emailed invite with a password, signed in or not", () => {
    expect(inviteStep(preview({ link_only: false }), false)).toEqual({ kind: "password" });
    expect(inviteStep(preview({ link_only: false }), true)).toEqual({ kind: "password" });
  });
});

describe("inviteError", () => {
  it("tells a newcomer whose address has an account to sign in", () => {
    expect(inviteError("CONFLICT", true, "x")).toMatch(/Sign in instead/);
  });
  it("doesn't tell an expired invite from a wrong password", () => {
    expect(inviteError("INVALID_CREDENTIALS", false, "x")).toMatch(/password isn't right, or this invite/);
  });
});

// r[verify oidc.provider.login-page.password-reset]
describe("resetError", () => {
  it("asks for a new link when the token is spent", () => {
    expect(resetError("INVALID_CREDENTIALS", "x")).toMatch(/Ask for a new one/);
  });
  it("explains a refused password in the page's own words", () => {
    expect(resetError("INVALID_REQUEST", "x")).toMatch(/at least 8 characters/);
  });
});

describe("newPasswordProblem", () => {
  it("wants eight characters, typed the same twice", () => {
    expect(newPasswordProblem("short", "short")).toMatch(/at least 8/);
    expect(newPasswordProblem("long enough", "long enougj")).toMatch(/don't match/);
    expect(newPasswordProblem("long enough", "long enough")).toBeNull();
  });
});

// r[verify oidc.provider.login-page.totp]
describe("needsStepUp", () => {
  const now = 1_800_000_000;
  it("steps up when the sign-in is old or its time unknown", () => {
    expect(needsStepUp(undefined, now)).toBe(true);
    expect(needsStepUp(now - 10 * 60, now)).toBe(true);
  });
  it("doesn't for a recent sign-in", () => {
    expect(needsStepUp(now - 60, now)).toBe(false);
  });
});

describe("setsUpFactor", () => {
  // r[verify oidc.provider.login-page.mfa-setup]
  it("sets up an authenticator app when there is no factor to prove", () => {
    expect(setsUpFactor(0)).toBe(true);
  });
  it("asks for a code from a factor there is", () => {
    expect(setsUpFactor(1)).toBe(false);
    expect(setsUpFactor(2)).toBe(false);
  });
});

describe("groupedSecret", () => {
  it("groups a seed in fours", () => {
    expect(groupedSecret("ABCDEFGHIJ")).toBe("ABCD EFGH IJ");
  });
});

// r[verify oidc.provider.login-page.errors]
describe("errorText", () => {
  const error = (status: number, code: string, message = "the server's own words") =>
    new KonklavError(status, { error: { code, message } });

  it("never shows Konklav's message", () => {
    for (const [status, code] of [
      [400, "INVALID_REQUEST"],
      [401, "UNAUTHENTICATED"],
      [401, "INVALID_CREDENTIALS"],
      [401, "SESSION_ENDED"],
      [403, "FORBIDDEN"],
      [404, "NOT_FOUND"],
      [409, "CONFLICT"],
      [409, "SUBJECT_ERASED"],
      [429, "RATE_LIMITED"],
      [500, "INTERNAL"],
      [503, "OVERLOADED"],
      [503, "DATABASE_UNAVAILABLE"],
      [418, "SOMETHING_NEW"],
    ] as const) {
      expect(errorText(error(status, code))).not.toMatch(/server's own words/);
    }
  });
  it("says a session has ended", () => {
    expect(errorText(error(401, "SESSION_ENDED"))).toMatch(/Sign in again/);
  });
  it("goes by the status for a code it doesn't know", () => {
    expect(codeText("SOMETHING_NEW", 503)).toMatch(/isn't available right now/);
    expect(codeText("SOMETHING_NEW", 400)).toMatch(/SOMETHING_NEW/);
    expect(codeText(undefined, 502)).toMatch(/isn't available right now/);
  });
  it("says the network failed when fetch got no answer", () => {
    expect(errorText(new TypeError("Failed to fetch"))).toMatch(/Couldn't reach the server/);
  });
  it("keeps the page's own sentences", () => {
    expect(errorText(new Error("That password isn't right."))).toBe("That password isn't right.");
  });
});

describe("federationError", () => {
  it("doesn't show a code it doesn't know", () => {
    expect(federationError("weird_code")).not.toMatch(/weird_code/);
  });
});

describe("retryAfterSeconds", () => {
  const now = Date.parse("2026-12-13T10:00:00Z");
  it("reads delay-seconds", () => {
    expect(retryAfterSeconds("75", now)).toBe(75);
  });
  it("reads an HTTP date", () => {
    expect(retryAfterSeconds("Sun, 13 Dec 2026 10:01:30 GMT", now)).toBe(90);
    expect(retryAfterSeconds("Sun, 13 Dec 2026 09:59:00 GMT", now)).toBe(0);
  });
  it("is undefined when absent or unreadable", () => {
    expect(retryAfterSeconds(null, now)).toBeUndefined();
    expect(retryAfterSeconds("soon", now)).toBeUndefined();
  });
});

// r[verify oidc.provider.login-page.password-change]
describe("passwordChangeError", () => {
  it("says the current password is wrong", () => {
    expect(passwordChangeError("INVALID_CREDENTIALS", "x")).toMatch(/current password isn't right/);
  });
  it("explains a refused new password", () => {
    expect(passwordChangeError("INVALID_REQUEST", "x")).toMatch(/at least 8 characters/);
  });
  it("leaves other codes to the general text", () => {
    expect(passwordChangeError("RATE_LIMITED", "general")).toBe("general");
  });
});

// r[verify oidc.provider.login-page.passwordless]
describe("passwordless sign-in", () => {
  it("asks for a new link or code when one is spent", () => {
    expect(emailLinkError("INVALID_CREDENTIALS", "x")).toMatch(/Ask for a new one/);
    expect(phoneCodeError("INVALID_CREDENTIALS", "x")).toMatch(/isn't right, or it has expired/);
    expect(emailLinkError("RATE_LIMITED", "general")).toBe("general");
  });
  it("sends numbers as Konklav keeps them", () => {
    expect(normalizePhone("+46 70-123 45.67")).toBe("+46701234567");
    expect(normalizePhone("+1 (555) 010-0199")).toBe("+15550100199");
  });
});

describe("passwordFeedback", () => {
  it("says when a password is long enough", () => {
    expect(passwordFeedback("short", "").longEnough).toBe(false);
    expect(passwordFeedback("long enough", "").longEnough).toBe(true);
  });
  it("waits while the repeat is still being typed", () => {
    expect(passwordFeedback("long enough", "long").mismatch).toBe(false);
    expect(passwordFeedback("long enough", "longer").mismatch).toBe(true);
    expect(passwordFeedback("long enough", "long enough").mismatch).toBe(false);
  });
});
