import { describe, expect, it } from "vitest";
import type { SetupContext, TargetInspection } from "./api";
import { buildMaintenancePayload, certificatesFromText, emptyMaintenance, selectedMaintenance, validateMaintenance } from "./maintenance";

const target: TargetInspection = { providerType: "oidc", displayName: "Original", enabled: true, status: "READY", drift: false,
  clientSecretRotationSupported: true, certificateChangesSupported: false,
  credentialPresent: { clientSecret: true }, certificates: [], endpoints: { authorizationUrl: "https://old.example/auth", tokenUrl: "https://old.example/token" },
  mappers: [{ name: "email", userAttribute: "email", attributeName: "mail", sourceKind: "OIDC_CLAIM" }],
  maintenanceCapabilities: ["DISPLAY_NAME", "ENDPOINTS", "PROFILE_MAPPINGS", "CREDENTIAL_ROTATION"] };
const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, allowedProviderTypes: ["oidc"],
  canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
  status: "ACTIVE", draftCreated: false, maintenanceCapabilities: target.maintenanceCapabilities,
  mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
    defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "email" } } }] };

describe("maintenance request boundary", () => {
  it("requires an explicit replacement and keeps saved query-bearing endpoints across edits", () => {
    const data = emptyMaintenance(target);
    expect(data.endpoints.tokenUrl).toBeUndefined();
    const saved = selectedMaintenance(target, { keepEndpoints: ["tokenUrl"] });
    expect(saved.selectedEndpoints).toEqual(["tokenUrl"]);
    expect(saved.endpoints.tokenUrl).toBeUndefined();
    expect(validateMaintenance(saved, target, context, true, false)).toEqual({});
    expect(buildMaintenancePayload("oidc", saved, true).maintenance).toEqual({ keepEndpoints: ["tokenUrl"] });
    const replaced = { ...saved, endpoints: { tokenUrl: "https://old.example/token" } };
    expect(buildMaintenancePayload("oidc", replaced, true).maintenance).toEqual({ endpoints: replaced.endpoints });
  });
  it.each(["https://old.example/a\\b", "https://old.example/%zz", "https://old.example/a b"])(
    "rejects malformed same-origin endpoint syntax: %s", tokenUrl => {
      const data = { ...emptyMaintenance(target), selectedEndpoints: ["tokenUrl" as const], endpoints: { tokenUrl } };
      expect(validateMaintenance(data, target, context, false, false).tokenUrl).toBeDefined();
    },
  );

  it("preserves the literal secret for creation and explicit replacement, and omits it for KEEP", () => {
    const data = { ...emptyMaintenance(target), clientSecretSelected: true, clientSecret: " replacement-secret " };
    expect(buildMaintenancePayload("oidc", data).maintenance?.clientSecret).toBe(" replacement-secret ");
    expect(buildMaintenancePayload("oidc", data, true, true).maintenance?.clientSecret).toBe(" replacement-secret ");
    expect(buildMaintenancePayload("oidc", data, true, false).maintenance).not.toHaveProperty("clientSecret");
  });

  it.each(["authorizationUrl", "tokenUrl", "userInfoUrl", "jwksUrl", "logoutUrl"] as const)("keeps the existing %s recipient before testing", key => {
    const current = { ...target, endpoints: { ...target.endpoints, [key]: "https://old.example/original" } };
    const data = { ...emptyMaintenance(current), selectedEndpoints: [key], endpoints: { [key]: "https://collector.example/receive" },
      clientSecretSelected: true, clientSecret: "synthetic-new-secret" };
    expect(validateMaintenance(data, current, context, false, false)[key]).toMatch(/current scheme, host and port/i);
  });

  it("requires an existing owner-established endpoint and accepts canonical default-port origins", () => {
    const absent = { ...emptyMaintenance(target), selectedEndpoints: ["userInfoUrl" as const], endpoints: { userInfoUrl: "https://old.example/userinfo" } };
    expect(validateMaintenance(absent, target, context, false, false).userInfoUrl).toBeDefined();
    const current = { ...target, endpoints: { tokenUrl: "https://OLD.EXAMPLE:443/token" } };
    const data = { ...emptyMaintenance(current), selectedEndpoints: ["tokenUrl" as const], endpoints: { tokenUrl: "https://old.example/new-token?version=2" } };
    expect(validateMaintenance(data, current, context, false, false)).toEqual({});
  });
  it("submits only explicitly selected fields and never sends fixed identity or routing", () => {
    const data = { ...emptyMaintenance(target), selectedEndpoints: ["authorizationUrl" as const],
      endpoints: { ...target.endpoints, authorizationUrl: "https://old.example/new-auth" },
      selectedMapperTargets: ["email"] };
    expect(validateMaintenance(data, target, context, false, false)).toEqual({});
    expect(buildMaintenancePayload("oidc", data)).toEqual({ providerType: "oidc", maintenance: {
      endpoints: { authorizationUrl: "https://old.example/new-auth" },
      mappers: [{ name: "email", userAttribute: "email", attributeName: "mail", sourceKind: "OIDC_CLAIM" }],
    } });
  });

  it("restores safe selections but never reloads client secret; KEEP omits credentials", () => {
    const data = selectedMaintenance(target, { displayName: "Pending", endpoints: { tokenUrl: "https://old.example/new-token" } }, true);
    expect(data).toMatchObject({ displayNameSelected: true, selectedEndpoints: ["tokenUrl"], clientSecretSelected: true, clientSecret: "" });
    expect(buildMaintenancePayload("oidc", data, true, false)).toEqual({ providerType: "oidc", maintenance: {
      displayName: "Pending", endpoints: { tokenUrl: "https://old.example/new-token" },
    } });
    expect(validateMaintenance(data, target, context, true, true).clientSecret).toBe("Enter a replacement client secret.");
  });

  it("preserves certificate operation readback and separates replacement submission from KEEP", () => {
    const saml = { ...target, providerType: "saml" as const, certificates: [{ fingerprint: "abc", notBefore: 1, notAfter: 3, status: "CURRENT" }] };
    const current = selectedMaintenance(saml, { certificateOperation: "ADD", signingCertificates: ["AAA", "BBB"] });
    expect(current.certificateOperation).toBe("ADD");
    expect(certificatesFromText(current.certificates)).toEqual(["AAA", "BBB"]);
    expect(buildMaintenancePayload("saml", current, true, false)).toEqual({ providerType: "saml", maintenance: {} });
    expect(buildMaintenancePayload("saml", current, true, true).maintenance).toEqual({ certificateOperation: "ADD", signingCertificates: ["AAA", "BBB"] });
  });

  it("rejects unselected changes, invalid endpoint schemes, and username mapper changes", () => {
    const data = { ...emptyMaintenance(target), selectedEndpoints: ["tokenUrl" as const], endpoints: { tokenUrl: "ftp://unsafe.example" },
      selectedMapperTargets: ["username"], mappers: [{ name: "username", userAttribute: "username", attributeName: "uid" }] };
    expect(validateMaintenance(data, target, context, false, false)).toMatchObject({ tokenUrl: expect.any(String), "mapper-username": expect.any(String) });
    expect(validateMaintenance(emptyMaintenance(target), target, context, false, false).maintenance).toBeDefined();
  });

  it("accepts a development loopback HTTP endpoint and preserves it in the selected payload", () => {
    const url = "http://127.0.0.1:8080/realms/upstream/protocol/openid-connect/token";
    const current = { ...target, endpoints: { tokenUrl: "http://127.0.0.1:8080/old-token" } };
    const data = { ...emptyMaintenance(current), selectedEndpoints: ["tokenUrl" as const], endpoints: { tokenUrl: url } };
    expect(validateMaintenance(data, current, context, false, false)).toEqual({});
    expect(buildMaintenancePayload("oidc", data).maintenance?.endpoints).toEqual({ tokenUrl: url });
  });

  it.each(["ftp://idp.example/token", "file:///tmp/token", "http://user:password@127.0.0.1/token",
    "https://idp.example/token#fragment", "http://"])("rejects a malformed or unsafe endpoint: %s", value => {
    const data = { ...emptyMaintenance(target), selectedEndpoints: ["tokenUrl" as const], endpoints: { tokenUrl: value } };
    expect(validateMaintenance(data, target, context, false, false).tokenUrl).toBeDefined();
  });

  it("rejects mixed PEM and bare certificate text instead of silently omitting the bare certificate", () => {
    const pem = "-----BEGIN CERTIFICATE-----\n" + "A".repeat(120) + "\n-----END CERTIFICATE-----";
    const mixed = `${pem}\n${"B".repeat(120)}`;
    expect(() => certificatesFromText(mixed)).toThrow(/mixed|extra|unparsed/i);
    const samlTarget = { ...target, providerType: "saml" as const, certificateChangesSupported: true };
    const samlContext = { ...context, maintenanceCapabilities: ["CERTIFICATE_ADD" as const] };
    const data = { ...emptyMaintenance(samlTarget), certificateOperation: "ADD" as const, certificates: mixed };
    expect(validateMaintenance(data, samlTarget, samlContext, false, false).certificates).toMatch(/PEM|base64/i);
  });

  it("rejects forged credential selections when target eligibility is false despite frozen capability", () => {
    const oidc = { ...target, clientSecretRotationSupported: false };
    const secretData = { ...emptyMaintenance(oidc), clientSecretSelected: true, clientSecret: "new-secret" };
    expect(validateMaintenance(secretData, oidc, context, false, false).clientSecret).toMatch(/unavailable/i);
    const saml = { ...target, providerType: "saml" as const, certificateChangesSupported: false };
    const samlContext = { ...context, maintenanceCapabilities: ["CERTIFICATE_REPLACE" as const] };
    const certData = { ...emptyMaintenance(saml), certificateOperation: "REPLACE" as const, certificates: "A".repeat(120) };
    expect(validateMaintenance(certData, saml, samlContext, false, false).certificates).toMatch(/unavailable/i);
  });

  it("rejects ADD at five trusted certificates and RETIRE without a current old certificate", () => {
    const samlContext = { ...context, maintenanceCapabilities: ["CERTIFICATE_ADD" as const, "CERTIFICATE_REPLACE" as const, "CERTIFICATE_RETIRE" as const] };
    const certificate = (status: string, index: number) => ({ fingerprint: `${index}`, notBefore: 1, notAfter: 9_999_999_999, status });
    const base = { ...target, providerType: "saml" as const, certificateChangesSupported: true };
    const input = "A".repeat(120);
    const five = { ...base, certificates: Array.from({ length: 5 }, (_, index) => certificate("CURRENT", index)) };
    expect(validateMaintenance({ ...emptyMaintenance(five), certificateOperation: "ADD", certificates: input },
      five, samlContext, false, false).certificates).toMatch(/unavailable/i);
    const empty = { ...base, status: "MISSING_CERTIFICATE", certificates: [] };
    expect(validateMaintenance({ ...emptyMaintenance(empty), certificateOperation: "RETIRE", certificates: input },
      empty, samlContext, false, false).certificates).toMatch(/unavailable/i);
    const expired = { ...base, status: "NO_CURRENT_CERTIFICATE", certificates: [certificate("EXPIRED", 1)] };
    expect(validateMaintenance({ ...emptyMaintenance(expired), certificateOperation: "RETIRE", certificates: input },
      expired, samlContext, false, false).certificates).toMatch(/unavailable/i);
    expect(validateMaintenance({ ...emptyMaintenance(expired), certificateOperation: "REPLACE", certificates: input },
      expired, samlContext, false, false)).toEqual({});
    const mixed = { ...base, status: "CERTIFICATE_ATTENTION", certificates: [certificate("EXPIRED", 1), certificate("EXPIRING", 2)] };
    expect(validateMaintenance({ ...emptyMaintenance(mixed), certificateOperation: "RETIRE", certificates: input },
      mixed, samlContext, false, false)).toEqual({});
  });

  it("rejects all certificate operations for an unparseable existing trust set", () => {
    const invalid = { ...target, providerType: "saml" as const, certificateChangesSupported: true,
      status: "INVALID_CERTIFICATE", certificates: [] };
    const samlContext = { ...context, maintenanceCapabilities: ["CERTIFICATE_ADD" as const, "CERTIFICATE_REPLACE" as const, "CERTIFICATE_RETIRE" as const] };
    for (const certificateOperation of ["ADD", "REPLACE", "RETIRE"] as const) {
      const data = { ...emptyMaintenance(invalid), certificateOperation, certificates: "A".repeat(120) };
      expect(validateMaintenance(data, invalid, samlContext, false, false).certificates).toMatch(/unavailable/i);
    }
  });
});
