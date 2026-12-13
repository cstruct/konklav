import { describe, expect, it } from "vitest";

import { backTo, isNested } from "./history";

describe("the views Back steps back from", () => {
  it("returns from sign-in's and the account's nested views", () => {
    expect(isNested("reset-start") && backTo("reset-start")).toBe("sign-in");
    expect(isNested("phone") && backTo("phone")).toBe("sign-in");
    expect(isNested("change-password") && backTo("change-password")).toBe("account");
  });
  it("leaves the rest to the browser", () => {
    expect(isNested("sign-in")).toBe(false);
    expect(isNested("mfa")).toBe(false);
    expect(isNested("toString")).toBe(false);
  });
});
