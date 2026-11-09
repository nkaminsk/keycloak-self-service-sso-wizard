import { describe, expect, it } from "vitest";
import { provisioningLabel } from "./provisioning";

const now = Date.UTC(2026, 10, 8) / 1000;
const day = 86_400;

describe("provisioningLabel", () => {
  it("shows the upcoming token expiry", () => {
    const label = provisioningLabel(now + 30 * day, now);
    expect(label).toMatch(/^Provisioning on · expires /);
    expect(label).not.toMatch(/expired/);
  });

  it("says the token expired instead of showing a past date as upcoming", () => {
    expect(provisioningLabel(now - day, now)).toMatch(/^Provisioning on · token expired /);
  });

  it("omits the expiry when no live token is known", () => {
    expect(provisioningLabel(undefined, now)).toBe("Provisioning on");
  });
});
