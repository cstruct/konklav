import { describe, expect, it } from "vitest";

import { offerPasskeys } from "./autofill";

/** Resolves with null once `signal` aborts, as a cancelled request does. */
const untilAborted = (signal: AbortSignal) =>
  new Promise<null>((resolve) => signal.addEventListener("abort", () => resolve(null), { once: true }));

// r[verify oidc.provider.login-page.passkey-autofill]
describe("offerPasskeys", () => {
  it("hands over the passkey chosen", async () => {
    const chosen: string[] = [];
    await offerPasskeys(async () => "assertion", (found) => chosen.push(found), new AbortController().signal);
    expect(chosen).toEqual(["assertion"]);
  });

  it("renews the request before the ceremony expires", async () => {
    let asked = 0;
    const chosen: string[] = [];
    await offerPasskeys(
      async (signal) => {
        asked += 1;
        if (asked < 3) return untilAborted(signal);
        return "assertion";
      },
      (found) => chosen.push(found),
      new AbortController().signal,
      5,
    );
    expect(asked).toBe(3);
    expect(chosen).toEqual(["assertion"]);
  });

  it("stops when the form withdraws it, choosing nothing", async () => {
    const outer = new AbortController();
    let asked = 0;
    const chosen: string[] = [];
    const offering = offerPasskeys(
      (signal) => {
        asked += 1;
        return untilAborted(signal);
      },
      (found: string) => chosen.push(found),
      outer.signal,
      60_000,
    );
    outer.abort();
    await offering;
    expect(asked).toBe(1);
    expect(chosen).toEqual([]);
  });

  it("doesn't ask again when the browser ends the request by itself", async () => {
    let asked = 0;
    await offerPasskeys(
      async () => {
        asked += 1;
        return null;
      },
      () => {},
      new AbortController().signal,
      60_000,
    );
    expect(asked).toBe(1);
  });
});
