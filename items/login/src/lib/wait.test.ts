import { describe, expect, it } from "vitest";

import { formatWait, remainingSeconds, roughWait } from "./wait";

// r[verify oidc.provider.login-page.errors]
describe("the rate-limit countdown", () => {
  it("counts whole seconds down to zero", () => {
    expect(remainingSeconds(null, 1000)).toBe(0);
    expect(remainingSeconds(61_000, 1000)).toBe(60);
    expect(remainingSeconds(61_500, 1000)).toBe(61);
    expect(remainingSeconds(1000, 5000)).toBe(0);
  });
  it("shows minutes and seconds", () => {
    expect(formatWait(0)).toBe("0:00");
    expect(formatWait(45)).toBe("0:45");
    expect(formatWait(90)).toBe("1:30");
    expect(formatWait(725)).toBe("12:05");
  });
  it("tells screen readers the wait by the minute", () => {
    expect(roughWait(10)).toBe("about a minute");
    expect(roughWait(60)).toBe("about a minute");
    expect(roughWait(61)).toBe("about 2 minutes");
  });
});
