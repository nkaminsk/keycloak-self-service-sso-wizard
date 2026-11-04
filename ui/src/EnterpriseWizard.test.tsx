import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppFrame } from "./AppFrame";
import { policyMappersFor, emptyWizardData } from "./wizard";

it("prefills only profile defaults and leaves approved extras available to add", () => {
  const rules = [
    { id: "email", label: "Email", target: "email", required: true, sourceEditable: true, defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM" as const, name: "email" } } },
    { id: "extra_employee", label: "employeeId", target: "employeeId", required: false, sourceEditable: true, defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM" as const, name: "employeeId" } } },
  ];
  expect(policyMappersFor("oidc", rules, ["email"]).map(mapper => mapper.userAttribute)).toEqual(["email"]);
  expect(policyMappersFor("oidc", rules, []).map(mapper => mapper.userAttribute)).toEqual(["email"]);
  expect(policyMappersFor("oidc", rules).map(mapper => mapper.userAttribute)).toEqual(["email", "employeeId"]);
});
import { MappersStep } from "./steps/MappersStep";
import { MetadataStep } from "./steps/MetadataStep";
import { ServiceProviderDetailsStep } from "./steps/ServiceProviderDetailsStep";
import { WelcomeStep } from "./steps/WelcomeStep";
import type { MappingRule, SetupContext } from "./api";

const rules: MappingRule[] = [{ id: "employee", label: "Employee ID", target: "employeeId", required: true,
  sourceEditable: false, defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "staff_id" },
    saml: { kind: "SAML_ATTRIBUTE_NAME", name: "staffNumber" } } }];
const context: SetupContext = { organizationScoped: true, allowedProviderTypes: ["oidc"], canChooseOrganization: false,
  canChooseExistingIdentityProvider: false, canEditAlias: false, status: "DRAFT_CREATED", draftCreated: false,
  mappingRules: rules, allowedOidcAuthMethods: ["client_secret_basic", "private_key_jwt"] };
const env = { serverBaseUrl: "https://example.test", apiBase: "https://example.test/realms/r/idp-setup", realm: "r", locale: "en" };

describe("profile-driven wizard", () => {
  it.each(["oidc", "saml"] as const)("locks the saved %s protocol during editing before context refresh", providerType => {
    const host = document.createElement("div");
    host.innerHTML = renderToStaticMarkup(<WelcomeStep env={env}
      context={{ ...context, allowedProviderTypes: ["oidc", "saml"], draftCreated: false }}
      data={{ ...emptyWizardData, providerType }} update={() => {}} errors={{}} correcting />);
    const other = providerType === "oidc" ? "saml" : "oidc";
    expect(host.querySelector<HTMLButtonElement>(`[data-testid="provider-type-${other}"]`)?.disabled).toBe(true);
  });
  it("keeps saved OIDC endpoint details in Advanced and opens them for validation errors", () => {
    const data = { ...emptyWizardData, providerType: "oidc" as const, clientId: "demo-client", issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth", tokenUrl: "https://idp.example/token", jwksUrl: "https://idp.example/keys" };
    const host = document.createElement("div");
    const render = (errors: { tokenUrl?: string } = {}) => {
      host.innerHTML = renderToStaticMarkup(<MetadataStep env={env} context={context} data={data} update={() => {}} errors={errors} correcting metadataMode="manual" />);
      return host.querySelector('[data-testid="issuer"]')!.closest("details");
    };
    const advanced = render();
    expect(advanced).not.toBeNull();
    expect(advanced?.open).toBe(false);
    expect(host.querySelector('[data-testid="client-id"]')?.closest("details")).toBeNull();
    const savedSecret = host.querySelector<HTMLInputElement>('[data-testid="client-secret"]');
    expect(savedSecret).not.toBeNull();
    expect(savedSecret?.disabled).toBe(true);
    expect(savedSecret?.value).toBe("");
    expect(render({ tokenUrl: "Enter the token URL." })?.open).toBe(true);
  });
  it("defers SAML SP metadata until the connection-specific draft exists", () => {
    const markup = renderToStaticMarkup(<ServiceProviderDetailsStep env={env} context={context}
      data={{ ...emptyWizardData, providerType: "saml" }} update={() => {}} errors={{}} />);
    expect(markup).not.toContain("/protocol/saml/descriptor");
    expect(markup).not.toContain('data-testid="sp-metadata"');
    expect(markup).toContain("registration values");
  });

  it("uses frozen source, destination and required state", () => {
    const mappers = policyMappersFor("oidc", rules);
    expect(mappers).toEqual([{ name: "Employee ID", userAttribute: "employeeId", attributeName: "staff_id", sourceKind: "OIDC_CLAIM" }]);
    const markup = renderToStaticMarkup(<MappersStep env={env} context={context} data={{ ...emptyWizardData, providerType: "oidc", mappers }}
      update={() => {}} errors={{}} />);
    expect(markup).toContain("Employee ID");
    expect(markup).toContain("staff_id");
    expect(markup).toContain("disabled");
    expect(markup).toContain("Approved Keycloak user field");
    expect(markup).not.toContain("Remove Employee ID mapping");
    expect(markup).toMatch(/disabled=""[^>]*data-testid="add-mapper"|data-testid="add-mapper"[^>]*disabled=""/);
  });

  it("filters retired realm-signing authentication even when stale context advertises it", () => {
    const markup = renderToStaticMarkup(<MetadataStep metadataMode="manual" env={env} context={context} data={{ ...emptyWizardData, providerType: "oidc", clientAuthMethod: "client_secret_basic" }}
      update={() => {}} errors={{}} />);
    expect(markup).not.toContain("private key jwt");
    expect(markup).not.toContain("public JWKS URL");
    expect(markup).not.toContain("client secret post");
    expect(markup).toContain("data-testid=\"client-secret\"");
  });

  it("uses neutral extension attribution and a proportional same-origin brand asset", () => {
    const markup = renderToStaticMarkup(<AppFrame branding={{ name: "Example", logoAssetId: "123e4567-e89b-12d3-a456-426614174000", accent: "#006D77" }}
      apiBase="/realms/r/idp-setup">Page</AppFrame>);
    expect(markup).toContain("Example");
    expect(markup).toContain("/realms/r/idp-setup/brand-assets/123e4567-e89b-12d3-a456-426614174000");
    expect(markup).toContain("Powered by <strong>SSO Setup Links</strong>");
    expect(markup).toContain('class="sso-brand-image"');
    expect(markup).not.toContain('class="sso-logo-surface"');
    expect(markup).not.toContain('width="36"');
    expect(markup).toContain("--sso-primary-text:#FFFFFF");
  });
  it.each([["#FFFFFF", "#000000"], ["#000000", "#FFFFFF"], ["#FFFF00", "#000000"]])("uses contrasting primary text for %s", (accent, text) => {
    const markup = renderToStaticMarkup(<AppFrame branding={{ name: "Example", accent }}>Page</AppFrame>);
    expect(markup).toContain(`--sso-primary-text:${text}`);
  });
  it.each([["#FFFFFF", "#000000"], ["#000000", "#FFFFFF"], ["#FFFF00", "#000000"]])("keeps %s header color independent from buttons with contrasting text", (headerColor, text) => {
    const markup = renderToStaticMarkup(<AppFrame branding={{ name: "Example", accent: "#006D77", headerColor }}>Page</AppFrame>);
    expect(markup).toContain(`--sso-header-background:${headerColor}`);
    expect(markup).toContain(`--sso-header-text:${text}`);
    expect(markup).toContain("--sso-accent:#006D77");
    expect(markup).toContain("--sso-primary-text:#FFFFFF");
  });
});
