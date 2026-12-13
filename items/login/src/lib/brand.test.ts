import { describe, expect, it } from "vitest";

import { textOn } from "./brand";

// r[verify oidc.provider.login-page.branding]
describe("textOn", () => {
  it("puts white on dark accents and black on light ones", () => {
    expect(textOn("#3b4ce0")).toBe("#ffffff");
    expect(textOn("#0a7f5a")).toBe("#ffffff");
    expect(textOn("#ffd400")).toBe("#000000");
    expect(textOn("#7c8cff")).toBe("#000000");
  });
  it("refuses anything but #rrggbb", () => {
    expect(textOn("red")).toBeNull();
    expect(textOn("#fff")).toBeNull();
    expect(textOn("#3b4ce0; background: url(x)")).toBeNull();
  });
});
