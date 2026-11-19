import { describe, expect, it } from "vitest";

import {
  buildCreatePayload,
  buildRotationPayload,
  emptyWizardData,
  policyMappersFor,
} from "./wizard";
import { isStrictProbeConfirmed, validateActivateStep, validateIdentityProviderStep, validateMappingStep, validateRotationStep } from "./validation";
import type { ProbeResult, SetupContext } from "./api";

describe("recipient field validation", () => {
  it("preserves a mixed-case issuer and rejects issuer lists and queries in manual setup", () => {
    const data = { ...emptyWizardData, providerType: "oidc" as const, issuer: "https://Login.Example/acme" };
    expect(validateIdentityProviderStep(data).issuer).toBeUndefined();
    for (const suffix of ["/one,two", "?realm=acme"]) {
      expect(validateIdentityProviderStep({ ...data, issuer: data.issuer + suffix }).issuer).toMatch(/single issuer/);
    }
  });
  it("accepts escaped literal dots only for OIDC mapping paths", () => {
    const field = (providerType: "saml" | "oidc", attributeName: string) => validateMappingStep({ ...emptyWizardData,
      providerType, mappers: [{ userAttribute: "email", attributeName }] });
    expect(field("oidc", "profile\\.email")).toEqual({});
    expect(field("oidc", "profile\\email")).toHaveProperty("mapper-0");
    expect(field("saml", "profile\\.email")).toHaveProperty("mapper-0");
  });
  it.each(["oidc", "saml"] as const)("preserves a literal fixed %s source through validation and submission", providerType => {
    const rules = [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false,
      defaultSourceByProtocol: {
        oidc: { kind: "OIDC_CLAIM" as const, name: " email " },
        saml: { kind: "SAML_ATTRIBUTE_NAME" as const, name: " email " },
      } }];
    const data = { ...emptyWizardData, providerType, mappers: policyMappersFor(providerType, rules) };
    expect(validateMappingStep(data, rules)).toEqual({});
    expect(buildCreatePayload(data).mappers?.[0].attributeName).toBe(" email ");
    expect(validateMappingStep({ ...data, mappers: [{ ...data.mappers[0], attributeName: "email" }] }, rules))
      .toHaveProperty("rule-email");
  });

  it.each(["\tmail", "mail\n", ` ${"a".repeat(256)}`])("checks the entire literal mapping source: %j", attributeName => {
    expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName, userAttribute: "email" }] }))
      .toHaveProperty("mapper-0");
  });

  it("permits a tested single-organization connection without a domain", () => {
    const context = { purpose: "CREATE", organizationScoped: true } as SetupContext;
    expect(validateActivateStep(emptyWizardData, context, true)).toEqual({});
    expect(validateActivateStep(emptyWizardData, { ...context, requireTwoSuccessfulTests: true }, false)).toHaveProperty("requiredTests");
  });

  it("does not publish stale domain selection through a basic create payload", () => {
    const payload = buildCreatePayload({ ...emptyWizardData, domain: "legacy.example" });
    expect(payload).not.toHaveProperty("organizationSettings");
  });
  it("omits organization settings and domain requirements for a shared connection", () => {
    const data = { ...emptyWizardData, domain: "example.com" };
    expect(buildCreatePayload(data)).not.toHaveProperty("organizationSettings");
    expect(validateActivateStep({ ...data, domain: "" }, { organizationScoped: true, shared: true } as SetupContext, true)).not.toHaveProperty("domain");
  });
  const oidc = { ...emptyWizardData, providerType: "oidc" as const, issuer: "http://localhost:8080", authorizationUrl: "http://localhost:8080/auth", tokenUrl: "http://localhost:8080/token", userInfoUrl: "http://localhost:8080/userinfo", jwksUrl: "http://localhost:8080/jwks", clientId: "client", clientSecret: "secret" };
  it.each(['{"issuer":', '{"issuer":"http://localhost"}', '[]'])("rejects malformed or incomplete discovery: %s", metadataXml => {
    expect(validateIdentityProviderStep({ ...oidc, metadataXml })).toHaveProperty("metadataXml");
  });
  it("requires well formed SAML metadata with the correct root namespace", () => {
    for (const metadataXml of ['<EntityDescriptor>', '<other>EntityDescriptor</other>', '<EntityDescriptor />'])
      expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml })).toHaveProperty("metadataXml");
  });
  it("enforces metadata byte limits", () => {
    expect(validateIdentityProviderStep({ ...oidc, metadataXml: JSON.stringify({ issuer: "http://localhost", authorization_endpoint: "http://localhost/auth", token_endpoint: "http://localhost/token", jwks_uri: "http://localhost/jwks", padding: "é".repeat(33000) }) })).toHaveProperty("metadataXml");
  });
  it("rejects incomplete PEM wrappers and malformed base64 without claiming certificate trust", () => {
    for (const signingCertificate of ['-----BEGIN CERTIFICATE-----', '-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----', 'A'.repeat(101) + '='])
      expect(validateRotationStep({ ...emptyWizardData, signingCertificate })).toHaveProperty("signingCertificate");
    expect(validateRotationStep({ ...emptyWizardData, signingCertificate: 'A'.repeat(120) })).toEqual({});
  });
  it.each(["https:/idp.example/auth", "https:///idp.example/auth", "https:////idp.example/auth", "https://user:pass@idp.example/auth", "https://idp.example/auth#fragment", "https://idp.example/a b", "https://idp.example/" + "a".repeat(2048)])("rejects malformed endpoint %s", authorizationUrl => {
    expect(validateIdentityProviderStep({ ...oidc, authorizationUrl })).toHaveProperty("authorizationUrl");
  });
  it.each([undefined, null, ""])("accepts discovery without optional userinfo_endpoint: %s", userinfo_endpoint => {
    expect(validateIdentityProviderStep({ ...oidc, metadataXml: JSON.stringify({ issuer: oidc.issuer, authorization_endpoint: oidc.authorizationUrl, token_endpoint: oidc.tokenUrl, jwks_uri: oidc.jwksUrl, userinfo_endpoint }) })).toEqual({});
  });
  it("retains IPv6 authorities and explicit development ports", () => {
    expect(validateIdentityProviderStep({ ...oidc, authorizationUrl: "http://[::1]:8080/auth" })).toEqual({});
  });
  it("accepts development HTTP URLs and URI/friendly-name mapping sources", () => {
    expect(validateIdentityProviderStep(oidc)).toEqual({});
    expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName: "http://schemas.example/claims/emailaddress", userAttribute: "email" }, { attributeName: "Employee given name", userAttribute: "firstName" }] })).toEqual({});
  });
  it("rejects invalid sources and forbidden or malformed targets at the affected row", () => {
    for (const attributeName of ["a".repeat(257), "${ATTRIBUTE.mail}", "mail\taddress", "mail\\address"])
      expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName, userAttribute: "email" }] })).toHaveProperty("mapper-0");
    for (const userAttribute of ["roles", "attributes.email", "first name", "customField"])
      expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName: "mail", userAttribute }] })).toHaveProperty("mapper-0");
  });
  it("identifies both duplicate target rows", () => {
    const errors = validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName: "mail", userAttribute: "email" }, { attributeName: "otherMail", userAttribute: "email" }] });
    expect(errors).toHaveProperty("mapper-0"); expect(errors).toHaveProperty("mapper-1");
  });
  it("validates policy-required sources while preserving authorized custom targets", () => {
    const rules = [{ id: "employee", label: "Employee ID", target: "employeeId", required: true, sourceEditable: true, defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_FRIENDLY_NAME" as const, name: "Employee ID" } } }];
    expect(validateMappingStep({ ...emptyWizardData, mappers: [] }, rules)).toHaveProperty("rule-employee");
    expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName: "Employee ID", userAttribute: "employeeId" }] }, rules)).toEqual({});
    expect(validateMappingStep({ ...emptyWizardData, mappers: [{ attributeName: "", userAttribute: "employeeId" }] }, rules)).toHaveProperty("rule-employee");
  });
  it("recognizes transient identity inherited from SAML metadata", () => {
    expect(validateMappingStep({ ...emptyWizardData, metadataXml: '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor><NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat></IDPSSODescriptor></EntityDescriptor>' })).toHaveProperty("nameIdPolicyFormat");
  });
  it.each([
    ["urn:oasis:names:tc:SAML:2.0:nameid-format:transient", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", false],
    ["urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", true],
    ["urn:oasis:names:tc:SAML:2.0:nameid-format:transient", undefined, false],
  ] as const)("inherits only the IdP format with SP=%s and IdP=%s", (spFormat, idpFormat, blocked) => {
    const metadataXml = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:SPSSODescriptor><md:NameIDFormat>${spFormat}</md:NameIDFormat></md:SPSSODescriptor><md:IDPSSODescriptor>${idpFormat ? `<md:NameIDFormat>${idpFormat}</md:NameIDFormat>` : ""}</md:IDPSSODescriptor></md:EntityDescriptor>`;
    expect(Boolean(validateMappingStep({ ...emptyWizardData, metadataXml }).nameIdPolicyFormat)).toBe(blocked);
  });
  it.each([
    ["urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", false],
    ["urn:oasis:names:tc:SAML:2.0:nameid-format:transient", true],
  ] as const)("keeps explicit NameID format %s ahead of dual-role metadata", (nameIdPolicyFormat, blocked) => {
    const metadataXml = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:SPSSODescriptor><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat></md:SPSSODescriptor><md:IDPSSODescriptor><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat></md:IDPSSODescriptor></md:EntityDescriptor>';
    expect(Boolean(validateMappingStep({ ...emptyWizardData, metadataXml, nameIdPolicyFormat }).nameIdPolicyFormat)).toBe(blocked);
  });
  it("does not infer a format from foreign namespaces or ambiguous IdP descriptors", () => {
    const metadataXml = '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor><NameIDFormat xmlns="urn:unrelated">urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat></IDPSSODescriptor></EntityDescriptor>';
    expect(validateMappingStep({ ...emptyWizardData, metadataXml })).not.toHaveProperty("nameIdPolicyFormat");
    const ambiguous = '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor><NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat></IDPSSODescriptor><IDPSSODescriptor /></EntityDescriptor>';
    expect(validateMappingStep({ ...emptyWizardData, metadataXml: ambiguous })).not.toHaveProperty("nameIdPolicyFormat");
    expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml: ambiguous })).toHaveProperty("metadataXml");
  });
  it("rejects SAML metadata that is missing its sign-in endpoint or signing key", () => {
    expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml: '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:idp"><IDPSSODescriptor /></EntityDescriptor>' })).toHaveProperty("metadataXml");
  });
  it("accepts syntactically complete namespaced SAML and OIDC metadata, leaving trust checks to the server", () => {
    const metadataXml = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="urn:example:idp"><md:IDPSSODescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://localhost:8080/sso"/><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>';
    expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml })).toEqual({});
    expect(validateIdentityProviderStep({ ...oidc, metadataXml: JSON.stringify({ issuer: oidc.issuer, authorization_endpoint: oidc.authorizationUrl, token_endpoint: oidc.tokenUrl, userinfo_endpoint: oidc.userInfoUrl, jwks_uri: oidc.jwksUrl }) })).toEqual({});
  });
});

describe("typed setup payloads", () => {
  it.each(["", "{\"issuer\":\"https://idp.example\"}"])("preserves literal OIDC secret whitespace with discovery=%s", metadataXml => {
    const data = { ...emptyWizardData, providerType: "oidc" as const, clientSecret: " example-secret ", metadataXml };
    expect(buildCreatePayload(data).oidc?.clientSecret).toBe(" example-secret ");
  });

  it.each(["ATTRIBUTE", "FRIENDLY_ATTRIBUTE"] as const)("preserves the selected %s identity when importing SAML metadata", (principalType) => {
    const payload = buildCreatePayload({
      ...emptyWizardData, metadataXml: "<EntityDescriptor />",
      principalType, principalAttribute: " urn:example:immutable-id ",
      nameIdPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    });
    expect(payload.saml).toEqual({
      metadataXml: "<EntityDescriptor />", principalType, principalAttribute: "urn:example:immutable-id",
      nameIdPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
      signAuthnRequests: false,
    });
  });

  it("requires a named SAML identity attribute and rejects transient subject identity", () => {
    expect(validateMappingStep({ ...emptyWizardData, principalType: "ATTRIBUTE", principalAttribute: " " })).toHaveProperty("principalAttribute");
    expect(validateMappingStep({ ...emptyWizardData, principalType: "SUBJECT", nameIdPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" })).toHaveProperty("nameIdPolicyFormat");
    expect(validateMappingStep({ ...emptyWizardData, principalType: "ATTRIBUTE", principalAttribute: "employeeId", nameIdPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" })).toEqual({});
  });

  it("rotation payload cannot contain endpoints", () => {
    const payload = buildRotationPayload("oidc", {
      clientSecret: " new-secret ",
      signingCertificate: "ignored",
      authorizationUrl: "https://attacker.example/authorize",
    });

    expect(payload).toEqual({
      providerType: "oidc",
      rotation: { clientSecret: " new-secret " },
    });
    expect(JSON.stringify(payload)).not.toContain("attacker.example");
  });

  it("SAML rotation sends only the replacement certificate", () => {
    expect(
      buildRotationPayload("saml", {
        clientSecret: "ignored",
        signingCertificate: " certificate-body ",
      }),
    ).toEqual({
      providerType: "saml",
      rotation: { signingCertificates: ["certificate-body"] },
    });
  });

  it("create payload uses the typed OIDC boundary", () => {
    const payload = buildCreatePayload(
      {
        ...emptyWizardData,
        providerType: "oidc",
        issuer: "https://idp.example.com",
        authorizationUrl: "https://idp.example.com/authorize",
        tokenUrl: "https://idp.example.com/token",
        userInfoUrl: "https://idp.example.com/userinfo",
        jwksUrl: "https://idp.example.com/jwks",
        clientId: "client-id",
        clientSecret: "client-secret",
        clientAuthMethod: "client_secret_post",
        domain: "acme.example",
        mappers: [],
      },
    );

    expect(payload).toEqual({
      providerType: "oidc",
      oidc: {
        issuer: "https://idp.example.com",
        authorizationUrl: "https://idp.example.com/authorize",
        tokenUrl: "https://idp.example.com/token",
        userInfoUrl: "https://idp.example.com/userinfo",
        jwksUrl: "https://idp.example.com/jwks",
        clientId: "client-id",
        clientSecret: "client-secret",
        clientAuthMethod: "client_secret_post",
      },
      mappers: [],
    });
    expect(payload).not.toHaveProperty("config");
  });

  it("requires the credential selected by the rotation protocol", () => {
    expect(
      validateRotationStep({ ...emptyWizardData, providerType: "oidc" }),
    ).toHaveProperty("clientSecret");
    expect(
      validateRotationStep({ ...emptyWizardData, providerType: "saml" }),
    ).toHaveProperty("signingCertificate");
  });

  it("sends a JWT audience only with JWT client authentication", () => {
    const data = { ...emptyWizardData, providerType: "oidc" as const, clientAuthMethod: "client_secret_jwt" as const, clientSecret: "0123456789abcdef0123456789abcdef",
      jwtAudience: "ISSUER" as const, clientId: "client", issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth",
      tokenUrl: "https://idp.example/token", userInfoUrl: "https://idp.example/userinfo", jwksUrl: "https://idp.example/jwks" };
    expect(buildCreatePayload(data).oidc).toMatchObject({ clientAuthMethod: "client_secret_jwt", jwtAudience: "ISSUER" });
    expect(buildCreatePayload({ ...data, clientAuthMethod: "client_secret_post" }).oidc).not.toHaveProperty("jwtAudience");
    expect(validateIdentityProviderStep(data)).not.toHaveProperty("clientSecret");
  });
});

describe("issuer-required two-test activation policy", () => {
  const now = 1_800_000_000;
  const confirmed: ProbeResult = {
    available: true,
    run: 2,
    verdict: "STABLE_CONFIRMED",
    subjectStable: true,
    sameUser: true,
    recordedAt: now,
  };

  it.each([
    { available: false },
    { run: 1 },
    { verdict: "STABLE_LIKELY" as const },
    { verdict: "DIFFERENT_USER" as const },
    { verdict: "TRANSIENT_CONFIRMED" as const },
    { subjectStable: false },
    { sameUser: false },
    { recordedAt: now - 900 },
    { recordedAt: undefined },
  ])("rejects an incomplete, unsafe, or expired confirmation: %j", (patch) => {
    expect(isStrictProbeConfirmed({ ...confirmed, ...patch }, now)).toBe(false);
  });

  it("accepts a fresh, stable second result even when email comparison is unavailable", () => {
    expect(isStrictProbeConfirmed({ ...confirmed, sameUser: null }, now)).toBe(true);
  });

  it.each(["CREATE", "ROTATE_CREDENTIALS"] as const)("%s cannot bypass required tests through risk acceptance", (purpose) => {
    const context = {
      purpose,
      organizationScoped: false,
      requireTwoSuccessfulTests: true,
    } as SetupContext;
    const data = { ...emptyWizardData, acceptUntestedRisk: true };
    expect(validateActivateStep(data, context, false)).toHaveProperty("requiredTests");
    expect(validateActivateStep(data, context, true)).toEqual({});
  });

  it("preserves explicit risk acceptance for optional-policy links", () => {
    const context = { organizationScoped: false } as SetupContext;
    expect(validateActivateStep({ ...emptyWizardData, acceptUntestedRisk: true }, context, false)).toEqual({});
  });
});


it("accepts manual OIDC without user info while still rejecting an invalid supplied endpoint", () => {
  const data = { ...emptyWizardData, providerType: "oidc" as const, issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth", tokenUrl: "https://idp.example/token", jwksUrl: "https://idp.example/keys", clientId: "app", clientSecret: "secret" };
  expect(validateIdentityProviderStep(data)).toEqual({});
  expect(validateIdentityProviderStep({ ...data, userInfoUrl: "invalid" })).toHaveProperty("userInfoUrl");
});

it("includes explicit SAML request binding only when selected", () => {
  expect(buildCreatePayload({ ...emptyWizardData, requestBinding: "HTTP_POST" }).saml?.requestBinding).toBe("HTTP_POST");
  expect(buildCreatePayload(emptyWizardData).saml).not.toHaveProperty("requestBinding");
});
