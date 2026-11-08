import { describe, expect, it } from "vitest";

import type { SetupContext, TargetInspection } from "./api";
import { emptyMaintenance, validateMaintenance } from "./maintenance";
import { validateActivateStep, validateIdentityProviderStep } from "./validation";
import { emptyWizardData } from "./wizard";

const accepted = { ...emptyWizardData, acceptUntestedRisk: true };

describe("update links never activate untested", () => {
  it.each(["ROTATE_CREDENTIALS", "MAINTAIN"] as const)("%s requires a successful test even with the risk accepted", purpose => {
    const errors = validateActivateStep(accepted, { purpose } as SetupContext, false);
    expect(errors.requiredTests).toMatch(/successful sign-in test/i);
    expect(errors).not.toHaveProperty("acceptUntestedRisk");
    expect(validateActivateStep(accepted, { purpose } as SetupContext, true)).toEqual({});
  });

  it("create links keep the explicit risk acknowledgement", () => {
    expect(validateActivateStep(accepted, { purpose: "CREATE" } as SetupContext, false)).toEqual({});
    expect(validateActivateStep(emptyWizardData, { purpose: "CREATE" } as SetupContext, false))
      .toHaveProperty("acceptUntestedRisk");
  });
});

describe("login button names", () => {
  it.each(["x".repeat(101), "Acme‮SSO", "Acme​SSO", "Acme\nSSO"])("rejects %j", displayName => {
    expect(validateIdentityProviderStep({ ...emptyWizardData, providerType: "oidc", displayName }))
      .toHaveProperty("displayName");
  });

  it("accepts ordinary international names and leaves the name optional", () => {
    for (const displayName of ["", "Acme Corporation (Entra ID) – Zürich"]) {
      expect(validateIdentityProviderStep({ ...emptyWizardData, providerType: "oidc", displayName }))
        .not.toHaveProperty("displayName");
    }
  });

  it("maintenance uses the same 100-character limit as the server", () => {
    const target = { providerType: "oidc", displayName: "Original", enabled: true, status: "READY", drift: false,
      clientSecretRotationSupported: true, certificateChangesSupported: false, credentialPresent: {}, certificates: [],
      endpoints: {}, mappers: [], maintenanceCapabilities: ["DISPLAY_NAME"] } as unknown as TargetInspection;
    const context = { purpose: "MAINTAIN", maintenanceCapabilities: ["DISPLAY_NAME"] } as unknown as SetupContext;
    const data = { ...emptyMaintenance(target), displayNameSelected: true, displayName: "x".repeat(101) };
    expect(validateMaintenance(data, target, context, false, false)).toHaveProperty("displayName");
    expect(validateMaintenance({ ...data, displayName: "x".repeat(100) }, target, context, false, false))
      .not.toHaveProperty("displayName");
  });
});
