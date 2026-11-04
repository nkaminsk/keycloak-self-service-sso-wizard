import { expect, it } from "vitest";
import { blankPolicy, validatePolicyDraft } from "./profilePolicy";

it("starts with only server supported built-in mapping targets", () => {
  const policy = blankPolicy();
  expect(policy.mappings.map(rule => rule.target)).toEqual(["email", "firstName", "lastName"]);
  expect(policy).not.toHaveProperty("provisioning");
  expect(policy.allowedProviderIds).toEqual(["generic-saml", "generic-oidc"]);
});

it("rejects protected mapping names before profile publication", () => {
  const policy = blankPolicy();
  policy.mappings[0].target = "realmRole";
  expect(validatePolicyDraft(policy)).toMatch(/protected/i);
});

it("requires source defaults for every required protocol", () => {
  const policy = blankPolicy();
  policy.mappings[0].required = true;
  delete policy.mappings[0].defaultSourceByProtocol.oidc;
  expect(validatePolicyDraft(policy)).toMatch(/source/i);
});

it("requires two successful tests for any maintenance capability", () => {
  const policy = blankPolicy();
  policy.maintenanceCapabilities = ["ENDPOINTS"];
  expect(validatePolicyDraft(policy)).toMatch(/two successful/i);
  policy.requireTwoSuccessfulTests = true;
  expect(validatePolicyDraft(policy)).toBeUndefined();
});


it.each([NaN, Infinity, 0.5])("rejects malformed TTL seconds %s", seconds => {
  const policy = blankPolicy(); policy.defaultTtlSeconds = seconds;
  expect(validatePolicyDraft(policy)).toMatch(/lifetime/i);
});
it.each(["", "<Email>", "a".repeat(81)])("rejects malformed recipient labels %s", label => {
  const policy = blankPolicy(); policy.mappings[0].label = label;
  expect(validatePolicyDraft(policy)).toMatch(/label/i);
});
it("rejects malformed optional mapping sources but accepts custom claim URIs", () => {
  const policy = blankPolicy(); policy.mappings[0].defaultSourceByProtocol.oidc!.name = "<invalid>";
  expect(validatePolicyDraft(policy)).toMatch(/source/i);
  policy.mappings[0].defaultSourceByProtocol.oidc!.name = "https://claims.example/user/email";
  expect(validatePolicyDraft(policy)).toBeUndefined();
});
it("validates branding and completion URL structure", () => {
  const policy = blankPolicy(); policy.branding.name = "";
  expect(validatePolicyDraft(policy)).toMatch(/brand name/i);
  policy.branding.name = "Acme"; policy.completion.returnUrl = "https://example.com/?token=bad";
  expect(validatePolicyDraft(policy)).toMatch(/URL/i);
});
it("accepts independent header colors and rejects malformed CSS values", () => {
  const policy = blankPolicy();
  for (const headerColor of [undefined, null, "#fffefa", "#000000"]) {
    policy.branding.headerColor = headerColor;
    expect(validatePolicyDraft(policy)).toBeUndefined();
  }
  for (const headerColor of ["", "#fff", "red", "#000000;background:red"]) {
    policy.branding.headerColor = headerColor;
    expect(validatePolicyDraft(policy)).toMatch(/header color/i);
  }
});
it("bounds welcome copy while allowing plain paragraphs and empty defaults", () => {
  const policy = blankPolicy();
  policy.branding.welcomeHeading = ""; policy.branding.welcomeText = "First line\nSecond line";
  expect(validatePolicyDraft(policy)).toBeUndefined();
  policy.branding.welcomeText = "<b>Unsafe</b>";
  expect(validatePolicyDraft(policy)).toMatch(/plain text/i);
  policy.branding.welcomeText = "x".repeat(501);
  expect(validatePolicyDraft(policy)).toMatch(/500/);
  policy.branding.welcomeText = null; policy.branding.welcomeHeading = "x".repeat(81);
  expect(validatePolicyDraft(policy)).toMatch(/80/);
});


it.each(["saml", "oidc"] as const)("validates malformed stored %s sources even when that protocol is disabled", protocol => {
  const policy = blankPolicy(); policy.allowedProtocols = [protocol === "saml" ? "oidc" : "saml"];
  policy.allowedProviderIds = policy.allowedProtocols.map(item => `generic-${item}`);
  policy.mappings[0].defaultSourceByProtocol[protocol]!.name = "<invalid>";
  expect(validatePolicyDraft(policy)).toMatch(/source must contain/);
  delete policy.mappings[0].defaultSourceByProtocol[protocol]; expect(validatePolicyDraft(policy)).toBeUndefined();
});
it("rejects a username friendly-name source regardless of allowed protocols", () => {
  const policy = blankPolicy(); policy.allowedProtocols = ["oidc"]; policy.allowedProviderIds = ["generic-oidc"];
  policy.mappings[0].target = "username"; policy.mappings[0].defaultSourceByProtocol.saml = { kind: "SAML_ATTRIBUTE_FRIENDLY_NAME", name: "Stable username" };
  expect(validatePolicyDraft(policy)).toMatch(/not a friendly name/);
});
