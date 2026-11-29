import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import type { DraftRequest, DraftView, ProbeResult, SetupContext, SetupLinkPurpose } from "./api";

let root: Root;
let container: HTMLDivElement;
let popup: { opener: unknown; location: { replace: ReturnType<typeof vi.fn> }; close: ReturnType<typeof vi.fn> };
const now = 1_800_000_000;
const createdDraft = { status: "DRAFT_CREATED", testAvailable: true, startTestUrl: "/realms/customer/idp-setup/session/test" };
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

it("shows the profile welcome copy while keeping the connection steps fixed", async () => {
  vi.stubGlobal("fetch", async (input: string) => input.endsWith("/exchange")
    ? json({ csrfToken: "csrf", expiresAt: now + 3600 })
    : json({ purpose: "CREATE", allowedProviderTypes: ["oidc", "saml"], draftCreated: false,
      branding: { name: "Example app", welcomeHeading: "Connect to Example app", welcomeText: "Set up your organization’s single sign-on.",
        introduction: "Find setup instructions at https://docs.example.com/sso." } }));
  await act(async () => root.render(<App />));
  expect(container.querySelector("h1")?.textContent).toBe("Connect to Example app");
  expect(container.textContent).toContain("Set up your organization’s single sign-on.");
  expect(container.querySelector('.sso-introduction a')?.getAttribute("href")).toBe("https://docs.example.com/sso");
  expect(container.textContent).toContain("Choose connection type");
});

it.each(["ACTIVE", "ACTIVATED"])("offers separate return and support actions only after completion (%s)", async status => {
  vi.stubGlobal("fetch", async (input: string) => input.endsWith("/exchange")
    ? json({ csrfToken: "csrf", expiresAt: now + 3600 })
    : json({ purpose: "CREATE", allowedProviderTypes: ["oidc"], status, draftCreated: false,
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      completion: { returnUrl: "https://app.example.com/settings/sso", supportUrl: "https://support.example.com/sso" } }));
  await act(async () => root.render(<App />));
  const actions = container.querySelector('nav[aria-label="After-setup links"]');
  if (status === "ACTIVE") {
    expect(actions).toBeNull();
    expect(container.querySelector('a[href="https://app.example.com/settings/sso"]')).toBeNull();
  } else {
    expect(Array.from(actions?.querySelectorAll("a") ?? []).map(link => [link.textContent, link.getAttribute("href")]))
      .toEqual([["Return to your application", "https://app.example.com/settings/sso"], ["Get support", "https://support.example.com/sso"]]);
  }
});

it.each([false, true])("keeps domain aftercare and organization routing out of completed invitations (organization scope: %s)", async organizationScoped => {
  const requested: string[] = [];
  vi.stubGlobal("fetch", async (input: string) => {
    requested.push(input);
    if (input.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    return json({ purpose: "CREATE", organizationScoped, allowedProviderTypes: ["oidc"],
      status: "ACTIVATED", draftCreated: false,
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false });
  });
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain("Your connection is active.");
  expect(container.querySelector('[aria-label="Domain ownership"]')).toBeNull();
  expect(container.querySelector(".sso-provisioning")).toBeNull();
  expect(requested.some(path => path.includes("/session/domains"))).toBe(false);
});

it.each(["retired_domain_policy", "retired_activation_policy", "retired_oidc_authentication"])("shows replacement guidance for a rejected %s invitation before draft recovery", async error => {
  const requested: string[] = [];
  vi.stubGlobal("fetch", async (input: string) => {
    requested.push(input);
    if (input.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/session")) return json({ error,
      errorDescription: "Ask the person who sent it for a new setup link." }, 409);
    throw new Error(`Unexpected legacy setup request: ${input}`);
  });
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain("Setup unavailable");
  expect(container.textContent).toContain("Ask the person who sent it for a new setup link.");
  expect(container.querySelector('[data-testid="next"]')).toBeNull();
  expect(container.querySelector('[aria-label="Domain ownership"]')).toBeNull();
  expect(requested.filter(path => !path.endsWith("/exchange") && !path.endsWith("/session"))).toEqual([]);
});

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(now * 1000);
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  popup = { opener: window, location: { replace: vi.fn() }, close: vi.fn() };
  vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  window.history.replaceState(null, "", "/realms/customer/idp-setup#ticket=capability");
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

async function openDraft(purpose: SetupLinkPurpose, providerType: "saml" | "oidc", requireTwoSuccessfulTests: boolean, result: ProbeResult, options: { shared?: boolean; organizationScoped?: boolean; startTestWait?: Promise<void>; activationError?: { error: string; errorDescription: string }; completed?: boolean; unsaved?: boolean; redirectUri?: string; provisioningOffered?: boolean } = {}) {
  let currentResult = result;
  let activation: unknown;
  const context: SetupContext = {
    purpose, organizationScoped: Boolean(options.shared || options.organizationScoped), shared: options.shared, organizationDisplayName: options.shared ? "Acme, Beta" : options.organizationScoped ? "Acme" : undefined, allowedProviderTypes: options.unsaved ? [providerType] : providerType === "oidc" ? ["saml", "oidc"] : ["oidc", "saml"],
    canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
    status: options.completed ? "ACTIVATED" : "TEST_STARTED", draftCreated: !options.completed && !options.unsaved, draftProviderType: providerType,
    testUrl: "https://idp.example/test", testReauthUrl: "https://idp.example/reauth", redirectUri: options.redirectUri ?? "https://keycloak.example/callback",
    requireTwoSuccessfulTests, provisioningOffered: options.provisioningOffered,
  };
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    if (input.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/session/bootstrap")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/probe-result")) return json(currentResult);
    if (input.endsWith("/test")) {
      await options.startTestWait;
      currentResult = { available: false, run: 0, verdict: "NONE" };
      return json({ testUrl: "https://idp.example/fresh-test", testReauthUrl: "https://idp.example/fresh-reauth", status: "TEST_STARTED", revision: 1 });
    }
    if (input.endsWith("/activate")) {
      activation = JSON.parse(String(init?.body));
      if (options.activationError) return json(options.activationError, 409);
      return json({ activated: true, linkedToOrganization: false, status: "ACTIVATED" });
    }
    if (input.endsWith("/session")) return json(context);
    throw new Error(`Unexpected setup request: ${input}`);
  }));
  await act(async () => root.render(<App />));
  return { setResult: (value: ProbeResult) => { currentResult = value; }, activation: () => activation };
}

const button = (id: string) => {
  const element = container.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`);
  expect(element).not.toBeNull();
  return element!;
};

it("moves focus to each new step heading and to the summary on unsuccessful validation", async () => {
  await openDraft("CREATE", "oidc", false, { available: false, run: 0, verdict: "NONE" }, { unsaved: true });
  for (const heading of ["Create application", "Configure connection"]) {
    button("next").focus();
    await act(async () => button("next").click());
    expect(document.activeElement?.tagName).toBe("H2");
    expect(document.activeElement?.textContent).toBe(heading);
  }
  await act(async () => button("next").click());
  expect(document.activeElement).toBe(container.querySelector(".sso-error-summary"));
  await act(async () => button("back").click());
  expect(document.activeElement?.textContent).toBe("Create application");
});

it("names missing manual endpoints and offers one route to discovery", async () => {
  await openDraft("CREATE", "oidc", false, { available: false, run: 0, verdict: "NONE" }, { unsaved: true });
  await act(async () => button("next").click());
  await act(async () => button("next").click());
  await act(async () => button("metadata-mode-manual").click());
  await act(async () => button("next").click());
  const summary = container.querySelector(".sso-error-summary");
  expect(document.activeElement).toBe(summary);
  const endpointLinks = ["issuer", "authorization-url", "token-url", "jwks-url"].map(id => summary?.querySelector(`a[href="#${id}"]`)?.textContent);
  expect(endpointLinks).toEqual(["Enter the issuer URL.", "Enter the authorization URL.", "Enter the token URL.", "Enter the JWKS URL."]);
  expect(container.textContent?.match(/switch to Automatic/gi)).toHaveLength(1);
  await act(async () => button("metadata-mode-automatic").click());
  expect(container.querySelector("#metadata-url")).not.toBeNull();
  expect(container.textContent).not.toMatch(/switch to Automatic/i);
});

async function editableCreationDraft(provider: "oidc" | "saml", result: ProbeResult = { available: false, run: 0, verdict: "NONE" }) {
  window.history.replaceState(null, "", "/realms/customer/idp-setup?setup=link-a");
  const requests: { path: string; init?: RequestInit }[] = [];
  const context = { purpose: "CREATE", allowedProviderTypes: ["oidc", "saml"], draftProviderType: provider,
    status: "DRAFT_CREATED", draftCreated: true, allowDraftCorrections: true, requireTwoSuccessfulTests: true };
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    requests.push({ path, init });
    if (path.endsWith("/session/bootstrap")) return json({ csrfToken: "csrf", expiresAt: now + 3600, contextId: "link-a" });
    if (path.includes("/registration/")) return json({ providerType: provider, redirectUri: "https://login.example/callback", entityId: "urn:sp", metadataUrl: null });
    if (path.endsWith("/session/draft")) return json({ providerType: provider, draftRevision: 3,
      configuration: { clientId: "saved-client", issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth", tokenUrl: "https://idp.example/token", jwksUrl: "https://idp.example/keys", clientAuthMethod: "client_secret_post", idpEntityId: "urn:idp", singleSignOnServiceUrl: "https://idp.example/saml" },
      credentialPresent: { clientSecret: provider === "oidc", signingCertificate: provider === "saml" }, mappers: [{ attributeName: "custom_mail", userAttribute: "email" }] });
    if (path.endsWith("/session/probe-result")) return json(result);
    if (path.endsWith("/session")) return json(context);
    throw Error(`Unexpected request: ${path}`);
  });
  await act(async () => root.render(<App />));
  return requests;
}

it.each(["oidc", "saml"] as const)("navigates backwards through every saved %s creation step without cancelling or changing protocol", async provider => {
  const requests = await editableCreationDraft(provider);
  await clickText("Back");
  expect(container.textContent).toContain("Map claims");
  expect(container.querySelector('[data-testid="next"]')?.textContent).toContain("Save draft changes");
  await clickText("Back");
  expect(container.querySelector('[data-testid="client-id"], [data-testid="entity-id"]')).not.toBeNull();
  if (provider === "oidc") await fill("client-id", "edited-client");
  await clickText("Back");
  expect(container.textContent).toContain("Create application");
  expect(container.querySelector('[data-testid="redirect-uri"]')).not.toBeNull();
  await clickText("Back");
  expect(container.textContent).toContain("Choose connection type");
  expect(button(`provider-type-${provider}`).getAttribute("aria-pressed")).toBe("true");
  expect(button(`provider-type-${provider === "oidc" ? "saml" : "oidc"}`).disabled).toBe(true);
  await act(async () => button(`provider-type-${provider}`).click());
  await clickText("Next"); await clickText("Next");
  if (provider === "oidc") expect(container.querySelector<HTMLInputElement>('[data-testid="client-id"]')?.value).toBe("edited-client");
  await clickText("Next");
  expect(container.querySelector<HTMLInputElement>('[data-testid="mapper-attribute-0"]')?.value).toBe("custom_mail");
  expect(requests.some(request => request.init?.method === "PUT" || request.init?.method === "POST" && request.path.endsWith("/session/draft"))).toBe(false);
});

it("restores still-valid server test results when saved-draft editing is cancelled", async () => {
  await editableCreationDraft("oidc", { available: true, run: 2, providerType: "oidc", verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now });
  expect(button("activate").disabled).toBe(false);
  await clickText("Back");
  await clickText("Cancel editing");
  expect(button("activate").disabled).toBe(false);
});

it("shows the saved OIDC secret control and clears a replacement only on explicit cancellation", async () => {
  const requests = await editableCreationDraft("oidc");
  await clickText("Edit draft settings");
  const secret = container.querySelector<HTMLInputElement>('[data-testid="client-secret"]');
  expect(secret).not.toBeNull(); expect(secret?.disabled).toBe(true);
  const replace = container.querySelector<HTMLInputElement>('#replace-client-secret')!;
  await act(async () => replace.click());
  await fill("client-secret", "new-secret");
  await clickText("Back"); await clickText("Next");
  expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.value).toBe("new-secret");
  await clickText("Cancel editing");
  expect(container.textContent).toContain("Test the connection");
  await clickText("Edit draft settings");
  expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.value).toBe("");
  expect(requests.some(request => request.init?.method === "PUT")).toBe(false);
});

async function fill(id: string, value: string) {
  const input = container.querySelector<HTMLInputElement>(`[data-testid="${id}"]`);
  expect(input, id).not.toBeNull();
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input!.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function clickText(label: string) {
  const target = [...container.querySelectorAll<HTMLButtonElement>("button")].find(item => item.textContent?.includes(label));
  expect(target, label).toBeDefined();
  await act(async () => target!.click());
}

async function editField(id: string, value: string) {
  const field = container.querySelector<HTMLInputElement | HTMLTextAreaElement>(`#${id}`)!;
  expect(field, id).not.toBeNull();
  await act(async () => {
    Object.getOwnPropertyDescriptor(field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, "value")!.set!.call(field, value);
    field.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function newOidcWithDiscovery(userinfo_endpoint: string | null | undefined, advertisedMethods?: string[]) {
  const requests: { path: string; init?: RequestInit }[] = [];
  const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["oidc"], canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false };
  vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
    requests.push({ path, init });
    if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.endsWith("/session")) return json(context);
    if (path.endsWith("/session/draft")) return json({ error: "invalid_configuration", errorDescription: "Provider rejected this configuration." }, 400);
    throw Error(`Unexpected ${path}`);
  }));
  await act(async () => root.render(<App />));
  await act(async () => button("next").click()); await act(async () => button("next").click());
  await act(async () => button("metadata-source-document").click());
  await editField("metadata-xml", JSON.stringify({ issuer: "https://idp.example", authorization_endpoint: "https://idp.example/auth", token_endpoint: "https://idp.example/token", jwks_uri: "https://idp.example/jwks", userinfo_endpoint, token_endpoint_auth_methods_supported: advertisedMethods }));
  await fill("client-id", "client"); await fill("client-secret", "secret");
  return requests;
}

describe("required two-test wizard flow", () => {
  it("activates a tested single-organization connection without domain controls or routing fields", async () => {
    const session = await openDraft("CREATE", "oidc", true,
      { available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now },
      { organizationScoped: true });
    expect(container.querySelector('[data-testid="domain-select"]')).toBeNull();
    expect(container.querySelector('[data-testid="hide-when-org-unknown"]')).toBeNull();
    expect(container.querySelector('[data-testid="hide-on-login"]')).toBeNull();
    expect(container.textContent).toContain("Hidden from the login page.");
    await act(async () => button("activate").click());
    expect(session.activation()).toEqual({ acceptUntestedRisk: false });
    expect(container.textContent).toContain("Single sign-on activated");
  });
  it("activates one shared connection without domain or membership controls", async () => {
    const session = await openDraft("CREATE", "oidc", false, { available: false, run: 0, verdict: "NONE" }, { shared: true });
    expect(container.querySelector('[data-testid="domain-select"]')).toBeNull();
    expect(container.querySelector('[data-testid="hide-when-org-unknown"]')).toBeNull();
    const risk = container.querySelector<HTMLInputElement>("#accept-untested-risk")!;
    await act(async () => risk.click());
    await act(async () => button("activate").click());
    expect(session.activation()).toEqual({ acceptUntestedRisk: true });
  });
  it.each(["CREATE", "ROTATE_CREDENTIALS"] as const)("restores the exact SAML SP metadata handoff for %s under a deployment prefix", async purpose => {
    await openDraft(purpose, "saml", true, { available: false, run: 0, verdict: "NONE" }, {
      redirectUri: "https://login.example/auth/realms/customer/broker/pending-123/endpoint",
    });
    expect(container.querySelector<HTMLInputElement>('[data-testid="redirect-uri"] input')?.value)
      .toBe("https://login.example/auth/realms/customer/broker/pending-123/endpoint");
    expect(container.querySelector<HTMLInputElement>('[data-testid="sp-metadata"] input')?.value)
      .toBe("https://login.example/auth/realms/customer/broker/pending-123/endpoint/descriptor");
  });

  it("keeps SAML metadata out of the OIDC registration handoff", async () => {
    await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
    expect(container.querySelector('[data-testid="redirect-uri"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="sp-metadata"]')).toBeNull();
  });

  it.each([false, true])("corrects an imported SAML draft with KEEP before reload (required mapping correction: %s)", async correctMapping => {
    const requests: { path: string; init?: RequestInit }[] = [];
    const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["saml"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "ACTIVE", draftCreated: false, allowDraftCorrections: true,
      mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
        defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] };
    const view: DraftView = { draftRevision: 1, status: "DRAFT_CREATED", providerType: "saml", displayName: "Imported",
      configuration: { idpEntityId: "https://idp.example/saml", singleSignOnServiceUrl: "https://idp.example/sso",
        singleLogoutServiceUrl: "https://idp.example/slo", nameIDPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        principalType: "SUBJECT" }, credentialPresent: { clientSecret: false, signingCertificate: true },
      mappers: [{ name: "email", userAttribute: "email", attributeName: "mail", sourceKind: "SAML_ATTRIBUTE_NAME" }] };
    vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/draft") && init?.method === "POST") return json(createdDraft);
      if (path.endsWith("/session/draft") && init?.method === "PUT") return json({ ...view, draftRevision: 2 });
      if (path.endsWith("/session/draft")) return json(view);
      if (path.endsWith("/session/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test", testReauthUrl: "https://idp.example/reauth" });
      if (path.endsWith("/session")) return json(context);
      throw Error(path);
    });
    await act(async () => root.render(<App />));
    await clickText("Next"); await clickText("Next");
    await act(async () => button("metadata-source-document").click());
    await editField("metadata-xml", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml"><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>Y2VydA==</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/sso"/><SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/slo"/></IDPSSODescriptor></EntityDescriptor>`);
    await clickText("Next"); await clickText("Create connection");
    expect(container.textContent).toContain("Test the connection");
    await clickText("Edit draft settings");
    await clickText("Next");
    if (correctMapping) await editField("rule-email", "emailAddress");
    await clickText("Save draft changes");
    const correction = requests.find(request => request.path.endsWith("/session/draft") && request.init?.method === "PUT");
    expect(correction).toBeDefined();
    const payload = JSON.parse(String(correction?.init?.body));
    expect(payload).toMatchObject({ credentialAction: "KEEP", draft: { providerType: "saml", saml: {
      entityId: "https://idp.example/saml", singleSignOnServiceUrl: "https://idp.example/sso", singleLogoutServiceUrl: "https://idp.example/slo" },
      mappers: [{ userAttribute: "email", attributeName: correctMapping ? "emailAddress" : "mail" }] } });
    expect(payload.draft.saml).not.toHaveProperty("metadataXml");
    expect(payload.draft.saml).not.toHaveProperty("signingCertificates");
    expect(container.textContent).toContain("Test the connection");
  });

  it.each([429, 503, "network"])("retries test startup on the saved correction after %s without creating another draft", async failure => {
    const mutations: { method: string; path: string; body?: string }[] = [];
    let startupAttempts = 0;
    const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["saml"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "TEST_STARTED", draftCreated: true, draftProviderType: "saml", allowDraftCorrections: true,
      testUrl: "https://idp.example/old-test", testReauthUrl: "https://idp.example/old-reauth" };
    const view: DraftView = { draftRevision: 3, status: "TEST_STARTED", providerType: "saml", displayName: "Imported",
      configuration: { idpEntityId: "https://idp.example/saml", singleSignOnServiceUrl: "https://idp.example/sso",
        nameIDPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", principalType: "SUBJECT" },
      credentialPresent: { clientSecret: false, signingCertificate: true }, mappers: [] };
    vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
      if (init?.method === "PUT" || init?.method === "POST") mutations.push({ method: init.method, path, body: String(init.body) });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/draft") && init?.method === "PUT") return json({ ...view, draftRevision: 4,
        configuration: { ...view.configuration, singleLogoutServiceUrl: "https://idp.example/saved-revision" } });
      if (path.endsWith("/session/draft") && init?.method === "POST") throw Error("A saved correction must not create another draft");
      if (path.endsWith("/session/draft")) return json(view);
      if (path.endsWith("/session/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
      if (path.endsWith("/session/test")) {
        if (++startupAttempts === 1) {
          if (failure === "network") throw new TypeError("Failed to fetch");
          return json({ error: "temporarily_unavailable" }, failure);
        }
        return json({ status: "TEST_STARTED", testUrl: "https://idp.example/revised-test", testReauthUrl: "https://idp.example/revised-reauth" });
      }
      if (path.endsWith("/session")) return json(context);
      throw Error(path);
    });
    await act(async () => root.render(<App />));
    await clickText("Edit draft settings");
    await fill("slo-url", "https://idp.example/saved-revision");
    await clickText("Next"); await clickText("Save draft changes");
    expect(container.textContent).toContain("Test the connection");
    expect(button("run-probe-1").disabled).toBe(true);
    await clickText("Retry test startup");
    expect(button("run-probe-1").disabled).toBe(false);
    expect(container.textContent).not.toContain("Retry test startup");
    expect(mutations.filter(item => item.path.endsWith("/session/test"))).toHaveLength(2);
    expect(mutations.filter(item => item.path.endsWith("/session/draft"))).toEqual([
      { method: "PUT", path: expect.stringContaining("/session/draft"), body: expect.any(String) },
    ]);
    await clickText("Edit draft settings");
    expect(container.querySelector<HTMLInputElement>('[data-testid="slo-url"]')?.value).toBe("https://idp.example/saved-revision");
    await clickText("Next"); await clickText("Save draft changes");
    const corrections = mutations.filter(item => item.method === "PUT");
    expect(JSON.parse(corrections[1].body!)).toMatchObject({ expectedDraftRevision: 4 });
  });

  it.each([[false, false], [true, false], [true, true]])("retains SAML signing after recovery (enabled=%s required=%s)", async (signed, required) => {
    let corrected: DraftRequest | undefined;
    const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["saml"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "TEST_STARTED", draftCreated: true, draftProviderType: "saml", allowDraftCorrections: true,
      testUrl: "https://idp.example/test", testReauthUrl: "https://idp.example/reauth" };
    const view: DraftView = { draftRevision: 3, status: "TEST_STARTED", providerType: "saml", displayName: "Imported",
      configuration: { idpEntityId: "https://idp.example/saml", singleSignOnServiceUrl: "https://idp.example/sso",
        singleLogoutServiceUrl: "https://idp.example/slo", nameIDPolicyFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", principalType: "SUBJECT",
        wantAuthnRequestsSigned: String(signed), authnRequestSigningRequired: String(required) },
      credentialPresent: { clientSecret: false, signingCertificate: true }, mappers: [] };
    vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/draft") && init?.method === "PUT") {
        corrected = JSON.parse(String(init.body)).draft;
        return json({ ...view, draftRevision: 4 });
      }
      if (path.endsWith("/session/draft")) return json(view);
      if (path.endsWith("/session/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
      if (path.endsWith("/session/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test", testReauthUrl: "https://idp.example/reauth" });
      if (path.endsWith("/session")) return json(context);
      throw Error(path);
    });
    await act(async () => root.render(<App />));
    await clickText("Edit draft settings");
    const signing = container.querySelector<HTMLInputElement>("#sign-authn-requests");
    expect(signing).not.toBeNull();
    expect(signing!.checked).toBe(signed);
    expect(signing!.disabled).toBe(required);
    await clickText("Next"); await clickText("Save draft changes");
    expect(corrected).not.toHaveProperty("displayName");
    expect(corrected?.saml).toMatchObject({ singleLogoutServiceUrl: "https://idp.example/slo", signAuthnRequests: signed });
    expect(corrected?.saml).not.toHaveProperty("metadataXml");
  });

  it.each([undefined, null, ""])("permits discovery without an optional userinfo endpoint: %s", async userinfo => {
    const requests = await newOidcWithDiscovery(userinfo);
    await act(async () => button("next").click());
    expect(container.querySelector("#metadata-xml-error")).toBeNull();
    expect(container.textContent).toContain("Map claims");
    await act(async () => button("next").click());
    expect(requests.some(item => item.path.endsWith("/session/draft"))).toBe(true);
  });
  it("keeps focus in an invalid mapping edit after a rejected draft submission", async () => {
    const requests = await newOidcWithDiscovery("https://idp.example/userinfo");
    await act(async () => button("next").click());
    await act(async () => button("add-mapper").click());
    await fill("mapper-attribute-0", "mail"); await fill("mapper-user-0", "email");
    await act(async () => button("next").click());
    expect(requests.filter(item => item.path.endsWith("/session/draft") && item.init?.method === "POST")).toHaveLength(1);
    expect(document.activeElement?.getAttribute("role")).toBe("alert");
    const source = container.querySelector<HTMLInputElement>("#mapper-0-attribute")!;
    source.focus(); await fill("mapper-attribute-0", "");
    expect(source.getAttribute("aria-invalid")).toBe("true"); expect(document.activeElement).toBe(source);
  });
  it.each([["CREATE", "oidc"], ["CREATE", "saml"], ["MAINTAIN", "oidc"], ["MAINTAIN", "saml"]] as const)("revalidates replacement to KEEP for %s %s and preserves unrelated errors/focus", async (purpose, providerType) => {
    const maintenance = purpose === "MAINTAIN";
    const context: SetupContext = { purpose, organizationScoped: false, allowedProviderTypes: [providerType], canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      draftCreated: true, status: "TEST_STARTED", allowDraftCorrections: true, draftProviderType: providerType, maintenanceCapabilities: ["ENDPOINTS", "CREDENTIAL_ROTATION", "CERTIFICATE_REPLACE"] };
    vi.stubGlobal("fetch", vi.fn(async (path: string) => {
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session")) return json(context);
      if (path.endsWith("/target-inspection")) return json({ providerType, displayName: "Existing", status: "READY", enabled: true, drift: false, clientSecretRotationSupported: true, certificateChangesSupported: true, credentialPresent: { clientSecret: providerType === "oidc", signingCertificate: providerType === "saml" }, certificates: [], endpoints: {}, mappers: [], maintenanceCapabilities: context.maintenanceCapabilities });
      if (path.endsWith("/draft")) return json({ providerType, draftRevision: 1, status: "TEST_STARTED", credentialPresent: { clientSecret: providerType === "oidc", signingCertificate: providerType === "saml" }, mappers: [], maintenanceClientSecretSelected: providerType === "oidc",
        maintenance: maintenance ? { endpoints: providerType === "oidc" ? { tokenUrl: "https://idp.example/token" } : { singleSignOnServiceUrl: "https://idp.example/sso" }, certificateOperation: providerType === "saml" ? "REPLACE" : undefined } : undefined,
        configuration: { issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth", tokenUrl: "https://idp.example/token", userInfoUrl: "https://idp.example/userinfo", jwksUrl: "https://idp.example/jwks", clientId: "client", idpEntityId: "urn:example:idp", singleSignOnServiceUrl: "https://idp.example/sso" } });
      if (path.endsWith("/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />)); await clickText("Edit draft settings");
    const replacement = container.querySelector<HTMLInputElement>('#replace-client-secret') ?? [...container.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')].find(input => input.parentElement?.textContent?.includes(maintenance ? "Replace the saved credential" : "Replace the existing credential"))!;
    await act(async () => replacement.click());
    const endpoint = maintenance ? providerType === "oidc" ? "maintenance-tokenUrl" : "maintenance-singleSignOnServiceUrl" : providerType === "oidc" ? "authorization-url" : "sso-url";
    await editField(endpoint, "invalid-url"); await act(async () => button("next").click());
    const credentialError = maintenance ? providerType === "oidc" ? "maintenance-client-secret-error" : "maintenance-certificates-error" : providerType === "oidc" ? "client-secret-error" : "signing-certificate-error";
    expect(container.querySelector(`#${credentialError}`)).not.toBeNull();
    replacement.focus(); await act(async () => replacement.click());
    expect(container.querySelector(`#${credentialError}`)).toBeNull();
    const credentialId = credentialError.replace(/-error$/, "");
    expect(container.querySelector(`.sso-error-summary a[href="#${credentialId}"]`)).toBeNull();
    expect(container.querySelector(`#${endpoint}`)?.getAttribute("aria-invalid")).toBe("true");
    expect(container.querySelector(`.sso-error-summary a[href="#${endpoint}"]`)).not.toBeNull();
    expect(document.activeElement).toBe(replacement);
  });
  it("blocks malformed metadata and mappings and links policy errors to their source fields", async () => {
    const requests: { path: string; init?: RequestInit }[] = [];
    const context = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["oidc"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
        defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "" } } }] } as SetupContext;
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: null, temporaryTestCallback: false, metadataUrl: null });
      if (path.endsWith("/exchange") || path.endsWith("/session/bootstrap")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session")) return json(context);
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />));
    await act(async () => button("next").click()); await act(async () => button("next").click());
    await act(async () => button("metadata-source-document").click());
    const metadata = container.querySelector<HTMLTextAreaElement>("#metadata-xml")!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(metadata, '{"issuer":');
      metadata.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => button("next").click());
    expect(metadata.getAttribute("aria-invalid")).toBe("true");
    expect(requests.some(item => item.path.endsWith("/session/draft"))).toBe(false);
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(metadata, "");
      metadata.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => button("metadata-mode-manual").click());
    for (const [id, value] of Object.entries({ issuer: "http://localhost:8080", "authorization-url": "http://localhost:8080/auth", "token-url": "http://localhost:8080/token", "userinfo-url": "http://localhost:8080/userinfo", "jwks-url": "http://localhost:8080/jwks", "client-id": "client", "client-secret": "secret" })) await fill(id, value);
    await act(async () => button("next").click()); await act(async () => button("next").click());
    const source = container.querySelector<HTMLInputElement>("#rule-email")!;
    expect(source.getAttribute("aria-invalid")).toBe("true");
    const anchor = container.querySelector<HTMLAnchorElement>('.sso-error-summary a[href="#rule-email"]')!;
    expect(anchor).not.toBeNull(); await act(async () => anchor.click()); expect(document.activeElement).toBe(source);
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(source, "http://schemas.example/email");
      source.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(source.getAttribute("aria-invalid")).toBe("false");
    expect(container.querySelector(".sso-error-summary")).toBeNull();
    expect(requests.some(item => item.path.endsWith("/session/draft"))).toBe(false);
  });
  it("keeps errors until corrected after submit and leaves focus in the edited field", async () => {
    await openDraft("ROTATE_CREDENTIALS", "oidc", false, { available: false, run: 0, verdict: "NONE" }, { unsaved: true });
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    const input = container.querySelector<HTMLInputElement>("#client-secret")!;
    input.focus();
    await fill("client-secret", " ");
    expect(input.getAttribute("aria-invalid")).toBe("true");
    expect(document.activeElement).toBe(input);
    await fill("client-secret", "replacement-secret");
    expect(input.getAttribute("aria-invalid")).not.toBe("true");
    expect(container.querySelector(".sso-error-summary")).toBeNull();
  });
  it("keeps a recovered ADD selection visible but blocks correction when old trust is now full", async () => {
    const requests: { path: string; init?: RequestInit }[] = [];
    const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, allowedProviderTypes: ["saml"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "TEST_STARTED", draftCreated: true, draftProviderType: "saml", allowDraftCorrections: true,
      requireTwoSuccessfulTests: true, maintenanceCapabilities: ["CERTIFICATE_ADD", "DISPLAY_NAME"],
      testUrl: "https://idp.example/test" };
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/target-inspection")) return json({ providerType: "saml", displayName: "Existing", enabled: true,
        status: "READY", drift: false, credentialPresent: { signingCertificate: true }, endpoints: {}, mappers: [],
        clientSecretRotationSupported: false, certificateChangesSupported: true,
        certificates: Array.from({ length: 5 }, (_, index) => ({ fingerprint: `${index}`, notBefore: 1, notAfter: now + 1000, status: "CURRENT" })),
        maintenanceCapabilities: context.maintenanceCapabilities });
      if (path.endsWith("/session/draft") && init?.method === "GET") return json({ draftRevision: 1, providerType: "saml",
        status: "DRAFT_CREATED", configuration: {}, credentialPresent: { clientSecret: false, signingCertificate: true },
        maintenance: { certificateOperation: "ADD", signingCertificates: ["A".repeat(120)] } });
      if (path.endsWith("/session/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
      if (path.endsWith("/session")) return json(context);
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />));
    await clickText("Edit draft settings");
    expect(container.querySelector<HTMLSelectElement>('[data-testid="maintenance-certificate-operation"]')?.value).toBe("ADD");
    expect(container.textContent).toContain("Pending certificate operation no longer available");
    await act(async () => button("next").click());
    expect(container.textContent).toContain("Certificate changes are unavailable for this connection.");
    expect(requests.some(item => item.path.endsWith("/session/draft") && item.init?.method === "PUT")).toBe(false);
  });
  it.each([
    { type: "oidc", capability: "CREDENTIAL_ROTATION", selector: "maintenance-secret-select", notice: "Client secret changes unavailable" },
    { type: "saml", capability: "CERTIFICATE_REPLACE", selector: "maintenance-certificate-operation", notice: "Certificate changes unavailable" },
  ] as const)("hides unsupported $type credential actions despite a frozen capability", async ({ type, capability, selector, notice }) => {
    const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, allowedProviderTypes: [type],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "ACTIVE", draftCreated: false, requireTwoSuccessfulTests: true, maintenanceCapabilities: [capability] };
    vi.stubGlobal("fetch", vi.fn(async (path: string) => {
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/target-inspection")) return json({ providerType: type, displayName: "Existing", enabled: true,
        status: "READY", drift: false, credentialPresent: {}, certificates: [], endpoints: {}, mappers: [],
        clientSecretRotationSupported: false, certificateChangesSupported: false, maintenanceCapabilities: [capability] });
      if (path.endsWith("/session")) return json(context);
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />));
    await clickText("Next");
    expect(container.querySelector(`[data-testid="${selector}"]`)).toBeNull();
    expect(container.textContent).toContain(notice);
  });
  it("stages the frozen source when selecting an existing noneditable maintenance mapping", async () => {
    const requests: { path: string; init?: RequestInit }[] = [];
    const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, allowedProviderTypes: ["oidc"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "ACTIVE", draftCreated: false, requireTwoSuccessfulTests: true, maintenanceCapabilities: ["PROFILE_MAPPINGS"],
      mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false,
        defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "new_mail" } } }] };
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/target-inspection")) return json({ providerType: "oidc", displayName: "Original", enabled: true,
        status: "READY", drift: false, credentialPresent: {}, certificates: [], endpoints: {},
        clientSecretRotationSupported: true, certificateChangesSupported: false,
        mappers: [{ name: "email", userAttribute: "email", attributeName: "old_mail", sourceKind: "OIDC_CLAIM" }],
        maintenanceCapabilities: ["PROFILE_MAPPINGS"] });
      if (path.endsWith("/session/draft") && init?.method === "POST") return json(createdDraft);
      if (path.endsWith("/session/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test" });
      if (path.endsWith("/session") && init?.method === "GET") return json(context);
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />));
    await clickText("Next");
    await act(async () => container.querySelector<HTMLInputElement>('[data-testid="maintenance-mapper-email-select"]')!.click());
    const source = container.querySelector<HTMLInputElement>('[data-testid="maintenance-mapper-email"]')!;
    expect(source.disabled).toBe(true);
    expect(source.value).toBe("new_mail");
    await act(async () => button("next").click());
    const posted = requests.find(item => item.path.endsWith("/session/draft") && item.init?.method === "POST");
    expect(JSON.parse(String(posted?.init?.body))).toEqual({ providerType: "oidc", maintenance: { mappers: [
      { name: "email", userAttribute: "email", attributeName: "new_mail", sourceKind: "OIDC_CLAIM" },
    ] } });
  });
  it("loads MAINTAIN inspection, sends selected display and endpoint only, and preserves redacted correction", async () => {
    const requests: { path: string; init?: RequestInit }[] = [];
    let revision = 1;
    const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, organizationDisplayName: "Acme",
      allowedProviderTypes: ["oidc"], canChooseOrganization: false,
      canChooseExistingIdentityProvider: false, canEditAlias: false, status: "ACTIVE", draftCreated: false,
      requireTwoSuccessfulTests: true, allowDraftCorrections: true,
      maintenanceCapabilities: ["DISPLAY_NAME", "ENDPOINTS", "CREDENTIAL_ROTATION"] };
    const inspection = { providerType: "oidc", displayName: "Original", enabled: true, status: "READY", drift: false,
      clientSecretRotationSupported: true, certificateChangesSupported: false,
      credentialPresent: { clientSecret: true }, certificates: [], endpoints: { authorizationUrl: "https://old.example/auth" },
      mappers: [], maintenanceCapabilities: context.maintenanceCapabilities };
    const view = () => ({ draftRevision: revision, providerType: "oidc", status: "DRAFT_CREATED", configuration: {},
      credentialPresent: { clientSecret: true, signingCertificate: false }, maintenanceClientSecretSelected: true,
      maintenance: { displayName: "Updated", endpoints: { authorizationUrl: "https://old.example/new-auth" } } });
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/target-inspection")) return json(inspection);
      if (path.endsWith("/session/draft") && init?.method === "POST") return json(createdDraft);
      if (path.endsWith("/session/draft") && init?.method === "GET") return json(view());
      if (path.endsWith("/session/draft") && init?.method === "PUT") { revision++; return json(view()); }
      if (path.endsWith("/session/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test" });
      if (path.endsWith("/session") && init?.method === "GET") return json(context);
      throw Error(`Unexpected ${path}`);
    }));
    await act(async () => root.render(<App />));
    expect(container.textContent).toContain("Update single sign-on");
    await clickText("Next");
    expect(container.textContent).toContain("Current connection: READY");
    expect(container.querySelector('[data-testid="maintenance-client-secret"]')).toBeNull();
    await act(async () => container.querySelector<HTMLInputElement>('[data-testid="maintenance-display-name-select"]')!.click());
    await fill("maintenance-display-name", "Updated");
    await act(async () => container.querySelector<HTMLInputElement>('[data-testid="maintenance-authorizationUrl-select"]')!.click());
    await fill("maintenance-authorizationUrl", "https://old.example/new-auth");
    await act(async () => container.querySelector<HTMLInputElement>('[data-testid="maintenance-secret-select"]')!.click());
    await fill("maintenance-client-secret", "new-client-secret");
    await act(async () => button("next").click());
    const posted = requests.find(item => item.path.endsWith("/session/draft") && item.init?.method === "POST");
    expect(JSON.parse(String(posted?.init?.body))).toEqual({ providerType: "oidc", maintenance: {
      displayName: "Updated", endpoints: { authorizationUrl: "https://old.example/new-auth" }, clientSecret: "new-client-secret",
    } });
    await clickText("Edit draft settings");
    expect(container.querySelector<HTMLInputElement>('[data-testid="maintenance-client-secret"]')?.value).toBe("");
    await act(async () => button("next").click());
    const corrected = requests.find(item => item.path.endsWith("/session/draft") && item.init?.method === "PUT");
    expect(JSON.parse(String(corrected?.init?.body))).toEqual({ expectedDraftRevision: 1, credentialAction: "KEEP",
      draft: { providerType: "oidc", maintenance: { displayName: "Updated", endpoints: { authorizationUrl: "https://old.example/new-auth" } } } });
  });
  it("forgets each submitted OIDC secret across create, correction, and later replacement edits", async () => {
    const requests: { path: string; init?: RequestInit }[] = [];
    const view = (revision: number) => ({ draftRevision: revision, status: "DRAFT_CREATED", providerType: "oidc",
      configuration: { issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth",
        tokenUrl: "https://idp.example/token", userInfoUrl: "https://idp.example/userinfo",
        jwksUrl: "https://idp.example/jwks", clientId: "client", clientAuthMethod: "client_secret_post" },
      credentialPresent: { clientSecret: true, signingCertificate: false }, mappers: [] });
    let revision = 1;
    const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["oidc"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "DRAFT_CREATED", draftCreated: false, allowDraftCorrections: true };
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
      if (path.endsWith("/session/draft") && init?.method === "POST") return json(createdDraft);
      if (path.endsWith("/session/draft") && init?.method === "PUT") return json(view(++revision));
      if (path.endsWith("/session/draft")) return json(view(revision));
      if (path.endsWith("/session/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test",
        testReauthUrl: "https://idp.example/reauth" });
      if (path.endsWith("/session")) return json(context);
      throw new Error(path);
    }));
    await act(async () => root.render(<App />));
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    await act(async () => button("metadata-mode-manual").click());
    for (const [id, value] of Object.entries({ issuer: "https://idp.example", "authorization-url": "https://idp.example/auth",
      "token-url": "https://idp.example/token", "userinfo-url": "https://idp.example/userinfo",
      "jwks-url": "https://idp.example/jwks", "client-id": "client", "client-secret": "first-secret" })) await fill(id, value);
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    expect(requests.some(request => request.init?.method === "POST" && request.path.endsWith("/session/draft"))).toBe(true);
    await clickText("Edit draft settings");
    await act(async () => container.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.value).toBe("");
    await act(async () => button("next").click());
    expect(requests.some(request => request.init?.method === "PUT" && request.path.endsWith("/session/draft"))).toBe(false);
    await fill("client-secret", "second-secret");
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    const correction = requests.find(request => request.init?.method === "PUT" && request.path.endsWith("/session/draft"));
    expect(JSON.parse(String(correction?.init?.body))).toMatchObject({ credentialAction: "REPLACE", draft: { oidc: { clientSecret: "second-secret" } } });
    await clickText("Edit draft settings");
    await act(async () => container.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.value).toBe("");
    await act(async () => button("next").click());
    expect(requests.filter(request => request.init?.method === "PUT" && request.path.endsWith("/session/draft"))).toHaveLength(1);
    expect(container.innerHTML).not.toContain("first-secret");
    expect(container.innerHTML).not.toContain("second-secret");
    await fill("client-secret", "third-secret");
    await act(async () => container.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    const corrections = requests.filter(request => request.init?.method === "PUT" && request.path.endsWith("/session/draft"));
    expect(corrections).toHaveLength(2);
    const keep = JSON.parse(String(corrections[1].init?.body));
    expect(keep.credentialAction).toBe("KEEP");
    expect(keep.draft.oidc).not.toHaveProperty("clientSecret");
    expect(container.innerHTML).not.toContain("third-secret");
  });
  it("reloads an owned draft and corrects endpoints while keeping its unreadable credential", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup?setup=link-a");
    const requests: { path: string; init?: RequestInit }[] = [];
    const context: SetupContext = { purpose: "CREATE", organizationScoped: false, allowedProviderTypes: ["oidc"],
      canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
      status: "TEST_STARTED", draftCreated: true, draftProviderType: "oidc", allowDraftCorrections: true,
      testUrl: "https://idp.example/test", testReauthUrl: "https://idp.example/reauth" };
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, init });
      if (path.endsWith("/session/bootstrap")) return json({ csrfToken: "csrf", expiresAt: now + 3600, contextId: "link-a" });
      if (path.endsWith("/session/draft") && init?.method === "PUT") return json({ draftRevision: 5, status: "DRAFT_CREATED", providerType: "oidc", configuration: {}, credentialPresent: { clientSecret: true, signingCertificate: false }, mappers: [] });
      if (path.endsWith("/session/draft")) return json({ draftRevision: 4, status: "TEST_STARTED", providerType: "oidc", displayName: "Old",
        configuration: { issuer: "https://idp.example", authorizationUrl: "https://idp.example/auth", tokenUrl: "https://idp.example/token",
          userInfoUrl: "https://idp.example/userinfo", jwksUrl: "https://idp.example/jwks", clientId: "client", clientAuthMethod: "client_secret_post" },
        credentialPresent: { clientSecret: true, signingCertificate: false }, mappers: [] });
      if (path.endsWith("/session/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
      if (path.endsWith("/session/test")) return json({ testUrl: "https://idp.example/new-test", testReauthUrl: "https://idp.example/new-reauth" });
      if (path.endsWith("/session")) return json(context);
      throw new Error(path);
    }));
    await act(async () => root.render(<App />));
    await act(async () => [...container.querySelectorAll("button")].find(item =>
      item.textContent?.includes("Edit draft settings"))?.click());
    expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.placeholder).toBe("Saved secret is kept");
    expect(container.querySelector<HTMLInputElement>('[data-testid="client-secret"]')?.disabled).toBe(true);
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    const correction = requests.find(request => request.path.endsWith("/session/draft") && request.init?.method === "PUT");
    expect(correction).toBeDefined();
    expect(JSON.parse(String(correction?.init?.body))).toMatchObject({ expectedDraftRevision: 4, credentialAction: "KEEP",
      draft: { providerType: "oidc", oidc: { clientId: "client", clientAuthMethod: "client_secret_post" } } });
    expect(JSON.parse(String(correction?.init?.body)).draft.oidc).not.toHaveProperty("clientSecret");
    expect(container.textContent).toContain("Test the connection");
  });
  it("reopens a saved draft without a fragment capability", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup");
    await openDraft("ROTATE_CREDENTIALS", "oidc", true, { available: true, run: 1, providerType: "oidc", verdict: "STABLE_LIKELY", recordedAt: now });
    expect(container.textContent).toContain("Test the replacement credential");
    expect(container.textContent).toContain("Redirect URI");
    expect(button("run-probe-2").disabled).toBe(false);
    expect(button("activate").disabled).toBe(true);
  });

  it("restores the completion screen when reopening an activated setup", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup");
    await openDraft("ROTATE_CREDENTIALS", "oidc", true, { available: false, run: 0, verdict: "NONE" }, { completed: true });
    expect(container.textContent).toContain("Credentials rotated");
    expect(container.querySelector('[data-testid="next"]')).toBeNull();
  });
  it("restores both sign-ins' returned claims without altering strict activation proof", async () => {
    const snapshot = (run: number) => ({ run, recordedAt: now, identitySource: "OIDC subject (sub)", userId: "person-123", truncated: false,
      sources: [{ label: "ID token claims", claims: [{ name: "department", valueJson: `"Department ${run}"` }] }] });
    await openDraft("CREATE", "oidc", true, { available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now,
      subjectStable: true, sameUser: true, details: [snapshot(1), snapshot(2)] });
    expect(container.querySelectorAll(".sso-test-details")).toHaveLength(2);
    expect(container.textContent).toContain("Department 1"); expect(container.textContent).toContain("Department 2");
    expect(button("activate").disabled).toBe(false);
  });
  it("expires each sign-in's displayed details at its own deadline", async () => {
    const snapshot = (run: number, recordedAt: number) => ({ run, recordedAt, identitySource: "OIDC subject (sub)", userId: "person-123", truncated: false,
      sources: [{ label: "ID token claims", claims: [{ name: "department", valueJson: `"Department ${run}"` }] }] });
    await openDraft("CREATE", "oidc", true, { available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now,
      subjectStable: true, sameUser: true, details: [snapshot(1, now - 120), snapshot(2, now)] });
    await act(async () => vi.advanceTimersByTimeAsync(780_000));
    expect(container.textContent).not.toContain("Department 1"); expect(container.textContent).toContain("Department 2");
    expect(button("activate").disabled).toBe(false);
    await act(async () => vi.advanceTimersByTimeAsync(120_000));
    expect(container.textContent).not.toContain("Department 2"); expect(button("activate").disabled).toBe(true);
  });
  it("keeps a received test result distinct from a later context refresh failure", async () => {
    const session = await openDraft("CREATE", "oidc", true, { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now });
    session.setResult({ available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now + 2, subjectStable: true, sameUser: true });
    const originalFetch = globalThis.fetch;
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => input.endsWith("/session")
      ? Promise.resolve(json({ errorDescription: "Refresh temporarily unavailable" }, 503)) : originalFetch(input, init));
    await act(async () => button("run-probe-2").click());
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(container.textContent).toContain("Stable identifier confirmed"); expect(container.textContent).toContain("Refresh temporarily unavailable");
    expect(container.textContent).not.toContain("No verified response was received");
  });
  it("treats the first SAML sign-in as progress and clears the pending message after confirmation", async () => {
    const session = await openDraft("CREATE", "saml", true, { available: true, run: 1, providerType: "saml", verdict: "SUSPECT", messageCode: "second_login_required", recordedAt: now });
    const first = () => container.querySelector('[data-testid="probe-1-result"]')!;
    expect(first().querySelector(".pf-m-warning")).toBeNull();
    expect(first().textContent).toContain("First sign-in received");
    expect(button("run-probe-2").disabled).toBe(false);
    expect(button("activate").disabled).toBe(true);
    session.setResult({ available: true, run: 2, providerType: "saml", verdict: "STABLE_CONFIRMED", messageCode: "stable_confirmed", subjectStable: true, sameUser: true, recordedAt: now + 2 });
    await act(async () => button("run-probe-2").click());
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(first().textContent).not.toContain("Sign in again");
    expect(container.querySelector(".sso-probe-card-complete")).toBeNull();
    expect(container.querySelector('[data-testid="probe-2-result"] .pf-m-success')).not.toBeNull();
    expect(button("activate").disabled).toBe(false);
  });
  it.each(["invalid_identifier", "required_claims_missing", "first_login_reauthentication_required", "second_login_reauthentication_required"])("keeps restarting both tests prominent after %s", async messageCode => {
    await openDraft("CREATE", "oidc", true, { available: true, run: 1, providerType: "oidc", verdict: "SUSPECT", messageCode, recordedAt: now });
    expect(button("run-probe-1").classList.contains("pf-m-primary")).toBe(true);
    expect(button("run-probe-2").classList.contains("pf-m-secondary")).toBe(true);
    expect(button("activate").disabled).toBe(true);
  });
  it.each([
    ["CREATE", "saml"], ["CREATE", "oidc"], ["ROTATE_CREDENTIALS", "saml"], ["ROTATE_CREDENTIALS", "oidc"],
  ] as const)("%s %s restores the draft protocol and permits activation only after a second stable sign-in", async (purpose, protocol) => {
    const session = await openDraft(purpose, protocol, true, { available: true, run: 1, providerType: protocol, verdict: "STABLE_LIKELY", recordedAt: now });
    expect(button("activate").disabled).toBe(true);
    expect(container.textContent).toContain(protocol === "oidc" ? "Redirect URI" : "Assertion consumer service (ACS) URL");
    expect(container.querySelector("#accept-untested-risk")).toBeNull();
    session.setResult({ available: true, run: 2, providerType: protocol, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now });
    await act(async () => button("run-probe-2").click());
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("activate").disabled).toBe(false);
    expect(container.querySelector("#accept-untested-risk")).toBeNull();
    await act(async () => button("activate").click());
    expect(session.activation()).toMatchObject({ acceptUntestedRisk: false });
    expect(container.textContent).toContain(purpose === "CREATE" ? "Single sign-on activated" : "Credentials rotated");
  });

  it.each(["oidc", "saml"] as const)("optional %s rotation enables Apply only after its first successful sign-in", async protocol => {
    const session = await openDraft("ROTATE_CREDENTIALS", protocol, false,
      { available: false, run: 0, verdict: "NONE" });
    expect(button("activate").disabled).toBe(true);
    expect(container.querySelector("#accept-untested-risk")).toBeNull();
    await act(async () => button("activate").click());
    expect(session.activation()).toBeUndefined();

    await act(async () => button("run-probe-1").click());
    expect(button("activate").disabled).toBe(true);
    session.setResult({ available: true, run: 1, providerType: protocol, verdict: "STABLE_LIKELY", recordedAt: now });
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("activate").disabled).toBe(false);
    await act(async () => button("activate").click());
    expect(session.activation()).toMatchObject({ acceptUntestedRisk: false });
  });

  it.each(["DIFFERENT_USER", "TRANSIENT_CONFIRMED"] as const)("keeps %s second results blocked", async (verdict) => {
    await openDraft("CREATE", "saml", true, { available: true, run: 2, verdict, subjectStable: false, sameUser: verdict !== "DIFFERENT_USER", recordedAt: now });
    expect(button("activate").disabled).toBe(true);
  });

  it("restarts the pair instead of treating the previous second result as a new first sign-in", async () => {
    const session = await openDraft("CREATE", "oidc", true, { available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now });
    expect(button("activate").disabled).toBe(false);
    expect(container.querySelector('[data-testid="run-probe-2"]')).toBeNull();
    await act(async () => button("run-probe-1").click());
    expect(button("activate").disabled).toBe(true);
    expect(button("run-probe-1").disabled).toBe(true);
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("activate").disabled).toBe(true);
    expect(container.querySelector('[data-testid="probe-1-result"]')).toBeNull();
    session.setResult({ available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now + 3 });
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("run-probe-2").disabled).toBe(false);
    expect(button("activate").disabled).toBe(true);
    session.setResult({ available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now + 6 });
    await act(async () => button("run-probe-2").click());
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("activate").disabled).toBe(false);
  });

  it("expires a restored confirmation and requires tests again before activation", async () => {
    await openDraft("ROTATE_CREDENTIALS", "oidc", true, { available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: null, recordedAt: now });
    expect(button("activate").disabled).toBe(false);
    await act(async () => vi.advanceTimersByTimeAsync(900_000));
    expect(button("activate").disabled).toBe(true);
    expect(container.querySelector("#accept-untested-risk")).toBeNull();
    const back = Array.from(container.querySelectorAll("button")).find((item) => item.textContent === "Back");
    expect(back?.disabled).toBe(true);
    expect(button("activate").disabled).toBe(true);
    expect(container.textContent).toContain("Sign-in confirmation expired");
  });

  it("resets a pending first proof before navigating the reserved popup", async () => {
    let finishReset!: () => void;
    const startTestWait = new Promise<void>((resolve) => { finishReset = resolve; });
    const session = await openDraft("CREATE", "oidc", true, { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now }, { startTestWait });
    await act(async () => button("run-probe-1").click());
    expect(window.open).toHaveBeenCalledWith("about:blank", "_blank");
    expect(popup.opener).toBeNull();
    expect(popup.location.replace).not.toHaveBeenCalled();
    await act(async () => finishReset());
    expect(popup.location.replace).toHaveBeenCalledWith("https://idp.example/fresh-test");
    session.setResult({ available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now });
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("run-probe-2").disabled).toBe(false);
    expect(button("activate").disabled).toBe(true);
    await act(async () => button("run-probe-2").click());
    expect(popup.location.replace).toHaveBeenLastCalledWith("https://idp.example/fresh-reauth");
  });

  it("keeps a fresh first result when the original proof expires before the second sign-in", async () => {
    const session = await openDraft("ROTATE_CREDENTIALS", "oidc", true, { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now - 899 });
    await act(async () => button("run-probe-2").click());
    session.setResult({ available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now + 2 });
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(container.querySelector('[data-testid="probe-1-result"]')).not.toBeNull();
    expect(button("run-probe-2").disabled).toBe(false);
    expect(button("activate").disabled).toBe(true);
    expect(container.textContent).toContain("fresh check");
    session.setResult({ available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now + 4 });
    await act(async () => button("run-probe-2").click());
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(button("activate").disabled).toBe(false);
  });

  it("clears stale confirmation after the server rejects strict activation and permits a new check", async () => {
    await openDraft("CREATE", "saml", true, { available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now }, {
      activationError: { error: "two_successful_tests_required", errorDescription: "Complete two successful sign-in tests as the same user before activating this connection." },
    });
    await act(async () => button("activate").click());
    expect(container.textContent).toContain("Complete two successful sign-in tests");
    expect(container.textContent).not.toContain("already been used");
    expect(button("activate").disabled).toBe(true);
    const back = Array.from(container.querySelectorAll("button")).find((item) => item.textContent === "Back");
    expect(back?.disabled).toBe(true);
    expect(button("run-probe-1").disabled).toBe(false);
    expect(container.querySelector('[data-testid="probe-2-result"]')).toBeNull();
    expect(button("activate").disabled).toBe(true);
  });

  it("retains explicit untested-risk acceptance for an optional link", async () => {
    const session = await openDraft("CREATE", "oidc", false, { available: false, run: 0, verdict: "NONE" });
    expect(button("activate").disabled).toBe(false);
    const risk = container.querySelector<HTMLInputElement>("#accept-untested-risk");
    expect(risk).not.toBeNull();
    await act(async () => risk!.click());
    await act(async () => button("activate").click());
    expect(session.activation()).toMatchObject({ acceptUntestedRisk: true });
  });

  it.each([1, 2] as const)("offers retesting or risk acceptance when optional run %s proof expires", async (run) => {
    const session = await openDraft("CREATE", "oidc", false, { available: true, run, verdict: run === 1 ? "STABLE_LIKELY" : "STABLE_CONFIRMED", recordedAt: now });
    expect(container.querySelector("#accept-untested-risk")).toBeNull();
    await act(async () => vi.advanceTimersByTimeAsync(900_000));
    const risk = container.querySelector<HTMLInputElement>("#accept-untested-risk");
    expect(risk).not.toBeNull();
    const back = Array.from(container.querySelectorAll("button")).find((item) => item.textContent === "Back");
    expect(back?.disabled).toBe(true);
    expect(button("run-probe-1").disabled).toBe(false);
    expect(container.textContent).toContain("Sign-in confirmation expired");
    await act(async () => container.querySelector<HTMLInputElement>("#accept-untested-risk")!.click());
    await act(async () => button("activate").click());
    expect(session.activation()).toMatchObject({ acceptUntestedRisk: true });
  });

  it("recovers an optional proof rejected by the server without reloading", async () => {
    await openDraft("CREATE", "saml", false, { available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now }, {
      activationError: { error: "untested_risk_acknowledgement_required", errorDescription: "Accept the risk before activating without a fresh test." },
    });
    await act(async () => button("activate").click());
    expect(container.querySelector("#accept-untested-risk")).not.toBeNull();
    expect(document.activeElement?.getAttribute("role")).toBe("alert");
    const back = Array.from(container.querySelectorAll("button")).find((item) => item.textContent === "Back");
    expect(back?.disabled).toBe(true);
    expect(button("run-probe-1").disabled).toBe(false);
  });

  it("focuses a validation summary and associates errors with the invalid input", async () => {
    await openDraft("ROTATE_CREDENTIALS", "oidc", false, { available: false, run: 0, verdict: "NONE" }, { unsaved: true });
    await act(async () => button("next").click());
    await act(async () => button("next").click());
    const input = container.querySelector<HTMLInputElement>("#client-secret")!;
    expect(input.getAttribute("aria-invalid")).toBe("true");
    const description = input.getAttribute("aria-describedby");
    expect(description).toBeTruthy();
    expect(document.getElementById(description!)?.textContent).toContain("replacement client secret");
    const summary = document.activeElement!;
    expect(summary.getAttribute("role")).toBe("alert");
    await act(async () => summary.querySelector<HTMLAnchorElement>('a[href="#client-secret"]')!.click());
    expect(document.activeElement).toBe(input);
  });

  it("announces asynchronous sign-in test progress and results", async () => {
    const session = await openDraft("CREATE", "oidc", false, { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now });
    await act(async () => button("run-probe-2").click());
    expect(container.querySelector('[role="status"][aria-live="polite"]')?.textContent).toContain("Waiting");
    session.setResult({ available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now + 2 });
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(container.querySelector('[role="status"][aria-live="polite"]')?.textContent).toContain("Stable");
  });
});

it("shows exact registration values before requesting credentials in a four-step journey", async () => {
  const requests: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    requests.push(path);
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.endsWith("/registration/oidc")) return json({ providerType: "oidc", redirectUri: "https://login.example/realms/customer/broker/reserved/endpoint", entityId: null, temporaryTestCallback: false, metadataUrl: null });
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc"], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />));
  expect(container.querySelectorAll('.sso-wizard-nav .pf-v5-c-progress-stepper__step')).toHaveLength(4);
  await act(async () => button("next").click());
  expect(container.querySelector<HTMLInputElement>('[data-testid="redirect-uri"] input')?.value).toBe("https://login.example/realms/customer/broker/reserved/endpoint");
  expect(container.querySelector('[data-testid="client-secret"]')).toBeNull();
  expect(requests.some(path => path.endsWith("/draft"))).toBe(false);
});

it("recovers immediately when a sign-in popup is closed and ignores a late cancelled verdict", async () => {
  const session = await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  await act(async () => button("run-probe-1").click());
  Object.assign(popup, { closed: true });
  await act(async () => vi.advanceTimersByTimeAsync(2000));
  expect(container.textContent).toContain("Sign-in was cancelled");
  expect(button("run-probe-1").disabled).toBe(false);
  session.setResult({ available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now });
  await act(async () => vi.advanceTimersByTimeAsync(80000));
  expect(button("activate").disabled).toBe(true);
});

function respondToProbe(read: () => Response | Promise<Response>) {
  const originalFetch = globalThis.fetch;
  const requests = vi.fn(read);
  vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
    input.endsWith("/probe-result") ? requests() : originalFetch(input, init));
  return requests;
}

it.each([
  [404, "This setup session is unavailable. Reopen the original invitation."],
  [410, "This setup link has expired or been revoked."],
] as const)("stops checking an unavailable setup link immediately after HTTP %i", async (status, message) => {
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  const requests = respondToProbe(() => json({ errorDescription: message }, status));
  await act(async () => button("run-probe-1").click());
  await act(async () => vi.advanceTimersByTimeAsync(2_000));
  expect(container.textContent).toContain("Setup unavailable");
  expect(container.textContent).toContain(message);
  expect(container.querySelector('[data-testid="run-probe-1"]')).toBeNull();
  await act(async () => vi.advanceTimersByTimeAsync(80_000));
  expect(requests).toHaveBeenCalledOnce();
});

it("allows a new sign-in test only after the server's rate-limit delay", async () => {
  await openDraft("CREATE", "oidc", true, { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now });
  const requests = respondToProbe(() => new Response(null, { status: 429, headers: { "Retry-After": "7" } }));
  await act(async () => button("run-probe-2").click());
  await act(async () => vi.advanceTimersByTimeAsync(2_000));
  expect(container.textContent).toMatch(/too many requests/i);
  expect(container.textContent).toMatch(/7 seconds/i);
  expect(container.textContent).not.toContain("No verified response");
  expect(button("run-probe-1").disabled).toBe(true);
  expect(button("run-probe-2").disabled).toBe(true);
  await act(async () => vi.advanceTimersByTimeAsync(6_999));
  await act(async () => button("run-probe-2").click());
  expect(requests).toHaveBeenCalledOnce();
  expect(button("run-probe-2").disabled).toBe(true);
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(button("run-probe-2").disabled).toBe(false);
  expect(container.textContent).not.toMatch(/7 seconds/i);
  requests.mockImplementation(() => json({ available: true, run: 2, verdict: "STABLE_CONFIRMED", recordedAt: now + 10, subjectStable: true, sameUser: true }));
  await act(async () => button("run-probe-2").click());
  await act(async () => vi.advanceTimersByTimeAsync(2_000));
  expect(button("activate").disabled).toBe(false);
});

it("accepts a sign-in result after a temporary network and server outage", async () => {
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  const requests = respondToProbe(() => json({ available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now + 6 }));
  requests.mockRejectedValueOnce(new TypeError("network error")).mockResolvedValueOnce(json({}, 503));
  await act(async () => button("run-probe-1").click());
  // A successful callback also closes the popup. Only a successful status read can distinguish it from cancellation.
  Object.assign(popup, { closed: true });
  await act(async () => vi.advanceTimersByTimeAsync(6_000));
  expect(button("run-probe-2").disabled).toBe(false);
  expect(container.textContent).not.toContain("Sign-in was cancelled");
});

it.each([false, true])("honors a service outage's Retry-After before polling again (restart=%s)", async restart => {
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  const requests = respondToProbe(() => json({ available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now + 10 }));
  requests.mockResolvedValueOnce(new Response(null, { status: 503, headers: { "Retry-After": "7" } }));
  await act(async () => button("run-probe-1").click());
  await act(async () => vi.advanceTimersByTimeAsync(2_000));
  if (restart) {
    await act(async () => button("cancel-probe").click());
    expect(container.textContent).toContain("Sign-in was cancelled");
    await act(async () => button("run-probe-1").click());
  }
  await act(async () => vi.advanceTimersByTimeAsync(6_999));
  expect(requests).toHaveBeenCalledOnce();
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(requests).toHaveBeenCalledTimes(2);
  expect(button("run-probe-2").disabled).toBe(false);
});

it("reports a persistent status outage separately from a healthy check with no sign-in", async () => {
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  respondToProbe(() => json({}, 503));
  await act(async () => button("run-probe-1").click());
  await act(async () => vi.advanceTimersByTimeAsync(80_000));
  expect(container.textContent).toMatch(/could not check the sign-in result/i);
  expect(container.textContent).not.toContain("We didn't detect a completed test login");
  expect(button("run-probe-1").disabled).toBe(false);
});

it("never treats a popup completion message as sign-in proof", async () => {
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" });
  await act(async () => button("run-probe-1").click());
  await act(async () => window.dispatchEvent(new MessageEvent("message", { origin: window.location.origin, source: popup as unknown as Window, data: { type: "idp-setup-probe-complete", verdict: "STABLE_CONFIRMED" } })));
  expect(button("activate").disabled).toBe(true);
});


it("imports a URL only when continuing and does not persist credentials before claim mapping", async () => {
  const mutations: { path: string; body: unknown }[] = [];
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: null, temporaryTestCallback: false, metadataUrl: null });
    if (init?.method === "POST") mutations.push({ path, body: JSON.parse(String(init.body)) });
    if (path.endsWith("/import-metadata")) return json({ document: JSON.stringify({ issuer: "https://idp.example", authorization_endpoint: "https://idp.example/auth", token_endpoint: "https://idp.example/token", jwks_uri: "https://idp.example/jwks" }) });
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc"], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />)); await clickText("Next"); await clickText("Next");
  expect(container.querySelector("#issuer")).toBeNull();
  expect(container.querySelector("#metadata-xml")).toBeNull();
  await fill("metadata-url", "https://idp.example/.well-known/openid-configuration");
  await fill("client-id", "client"); await fill("client-secret", "private-secret");
  expect(mutations).toHaveLength(0);
  await clickText("Next");
  expect(container.textContent).toContain("Map claims");
  expect(mutations).toEqual([{ path: expect.stringContaining("/import-metadata"), body: { providerType: "oidc", url: "https://idp.example/.well-known/openid-configuration" } }]);
});

it("explains missing required claims in the authoritative sign-in verdict", async () => {
  await openDraft("CREATE", "oidc", true, { available: true, run: 1, verdict: "SUSPECT", messageCode: "required_claims_missing", recordedAt: now });
  expect(container.textContent).toContain("required profile claim");
  expect(button("activate").disabled).toBe(true);
});

it("can start a resumed draft before its first pair of sign-in URLs has been issued", async () => {
  const context = { purpose: "CREATE", status: "DRAFT_CREATED", draftCreated: true, draftProviderType: "oidc",
    startTestUrl: "https://example.test/session/test", allowedProviderTypes: ["oidc"] };
  const pending = new Promise<Response>(() => {});
  const fetcher = vi.fn(async (path: string) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.endsWith("/session")) return json(context);
    if (path.endsWith("/probe-result")) return json({ available: false, run: 0, verdict: "NONE" });
    if (path.endsWith("/test")) return pending;
    throw Error(path);
  });
  vi.stubGlobal("fetch", fetcher);
  await act(async () => root.render(<App />));
  expect(button("run-probe-1").disabled).toBe(false);
  await act(async () => button("run-probe-1").click());
  expect(fetcher.mock.calls.some(([path]) => path.endsWith("/session/test"))).toBe(true);
  expect(popup.location.replace).not.toHaveBeenCalled();
});

it("cancels a pending startup and retries without letting its late response navigate the old popup", async () => {
  let finish!: () => void;
  await openDraft("CREATE", "oidc", true, { available: false, run: 0, verdict: "NONE" }, { startTestWait: new Promise<void>(resolve => { finish = resolve; }) });
  await act(async () => button("run-probe-1").click());
  await act(async () => button("cancel-probe").click());
  expect(button("run-probe-1").disabled).toBe(false);
  await act(async () => finish());
  expect(popup.location.replace).not.toHaveBeenCalled();
  await act(async () => button("run-probe-1").click());
  expect(popup.location.replace).toHaveBeenCalledOnce();
});
it("keeps credentials inaccessible when the registration lookup fails and offers a retry", async () => {
  let available = false;
  vi.stubGlobal("fetch", async (path: string) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.includes("/registration/")) return available ? json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: null, temporaryTestCallback: false, metadataUrl: null }) : json({ error: "temporarily_unavailable" }, 503);
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc"], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />)); await clickText("Next");
  expect(button("next").disabled).toBe(true);
  expect(container.querySelector("#client-secret")).toBeNull();
  available = true; await clickText("Retry loading registration");
  expect(button("next").disabled).toBe(false);
  await clickText("Next");
  expect(container.querySelector("#client-secret")).not.toBeNull();
});


it("selects an owner-allowed discovery authentication method before saving the draft", async () => {
  const requests = await newOidcWithDiscovery(undefined, ["client_secret_basic"]);
  await clickText("Next"); await clickText("Create connection");
  const request = requests.find(item => item.path.endsWith("/session/draft") && item.init?.method === "POST");
  expect(JSON.parse(String(request?.init?.body)).oidc.clientAuthMethod).toBe("client_secret_basic");
});

it("preserves an explicit authentication selection and reports a discovery mismatch in configuration", async () => {
  await newOidcWithDiscovery(undefined, ["client_secret_basic"]);
  const selector = container.querySelector<HTMLSelectElement>("#client-auth-method")!;
  await act(async () => { selector.value = "client_secret_post"; selector.dispatchEvent(new Event("change", { bubbles: true })); });
  await fill("client-secret", "secret");
  await clickText("Next");
  expect(container.querySelector("#client-auth-method-error")?.textContent).toContain("does not advertise");
  expect(container.querySelector("#client-auth-method")?.closest("details")?.open).toBe(true);
});
it.each(["oidc", "saml"] as const)("offers only custom connection buttons and uses the chosen %s protocol", async provider => {
  const requests: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    requests.push(path);
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.endsWith(`/registration/${provider}`)) return json({ providerType: provider, redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc", "saml"], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />));
  expect(container.querySelector("#provider-recipe")).toBeNull();
  expect(container.textContent).not.toMatch(/Entra|Okta|Google Workspace/);
  await clickText(provider === "oidc" ? "Custom OIDC" : "Custom SAML");
  expect(button(`provider-type-${provider}`).getAttribute("aria-pressed")).toBe("true");
  await clickText("Next");
  expect(container.textContent).toContain(provider === "oidc" ? "Redirect URI / callback URL" : "SP entity ID / Audience URI");
  expect(requests.filter(path => path.includes("/registration/"))).toEqual([expect.stringContaining(`/registration/${provider}`)]);
});
it("keeps an empty automatic document error on the visible document field", async () => {
  await newOidcWithDiscovery(undefined);
  await editField("metadata-xml", "");
  await clickText("Next");
  expect(container.querySelector("#metadata-xml-error")?.textContent).toContain("Upload or paste");
  expect(container.querySelector('.sso-error-summary a[href="#issuer"]')).toBeNull();
});

it("shows a neutral receipt in the callback popup and closes it without claiming a passed test", async () => {
  const close = vi.spyOn(window, "close").mockImplementation(() => {});
  window.history.replaceState(null, "", "/realms/customer/idp-setup?probe=complete");
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain("Sign-in response received");
  expect(container.textContent).not.toContain("Test login complete");
  expect(container.textContent).not.toContain("Stable identifier confirmed");
  await act(async () => vi.advanceTimersByTimeAsync(1500));
  expect(close).toHaveBeenCalledOnce();
  close.mockRestore();
});

it("keeps the retry's second sign-in URL when a cancelled startup responds late", async () => {
  let releaseFirst!: () => void;
  const firstStartup = new Promise<void>(resolve => { releaseFirst = resolve; });
  let startups = 0;
  let proof: ProbeResult = { available: false, run: 0, verdict: "NONE" };
  const context = { purpose: "CREATE", allowedProviderTypes: ["oidc"], status: "TEST_STARTED", draftCreated: true,
    draftProviderType: "oidc", requireTwoSuccessfulTests: true, testUrl: "https://idp.example/initial", testReauthUrl: "https://idp.example/initial-reauth" };
  vi.stubGlobal("fetch", async (path: string) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.endsWith("/probe-result")) return json(proof);
    if (path.endsWith("/test")) {
      const attempt = ++startups;
      if (attempt === 1) await firstStartup;
      return json({ status: "TEST_STARTED", testUrl: `https://idp.example/test-${attempt}`, testReauthUrl: `https://idp.example/reauth-${attempt}` });
    }
    return json(context);
  });
  await act(async () => root.render(<App />));
  await act(async () => button("run-probe-1").click());
  await act(async () => button("cancel-probe").click());
  await act(async () => button("run-probe-1").click());
  expect(popup.location.replace).toHaveBeenLastCalledWith("https://idp.example/test-2");
  proof = { available: true, run: 1, verdict: "STABLE_LIKELY", recordedAt: now };
  await act(async () => vi.advanceTimersByTimeAsync(2000));
  await act(async () => releaseFirst());
  await act(async () => button("run-probe-2").click());
  expect(popup.location.replace).toHaveBeenLastCalledWith("https://idp.example/reauth-2");
});

it.each(["client_secret_basic", "client_secret_post"] as const)("retains the owner-allowed %s method after switching protocols", async method => {
  let created: DraftRequest | undefined;
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: null, temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/draft")) {
      created = JSON.parse(String(init?.body));
      return json(createdDraft);
    }
    if (path.endsWith("/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test" });
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc", "saml"], allowedOidcAuthMethods: [method], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />));
  await act(async () => container.querySelector<HTMLInputElement>('#provider-type-saml')!.click());
  await act(async () => container.querySelector<HTMLInputElement>('#provider-type-oidc')!.click());
  await clickText("Next"); await clickText("Next");
  await act(async () => button("metadata-mode-manual").click());
  expect(container.querySelector<HTMLSelectElement>("#client-auth-method")?.value).toBe(method);
  for (const [id, value] of Object.entries({ issuer: "https://idp.example", "authorization-url": "https://idp.example/auth", "token-url": "https://idp.example/token", "jwks-url": "https://idp.example/jwks", "client-id": "app" })) await fill(id, value);
  await fill("client-secret", "secret");
  await clickText("Next"); await clickText("Create connection");
  expect(created?.oidc?.clientAuthMethod).toBe(method);
});

it("locks configuration controls while an automatic metadata import is pending", async () => {
  let finishImport!: () => void;
  const imported = new Promise<void>(resolve => { finishImport = resolve; });
  let created: DraftRequest | undefined;
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: null, temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/import-metadata")) {
      await imported;
      return json({ document: JSON.stringify({ issuer: "https://idp.example", authorization_endpoint: "https://idp.example/auth", token_endpoint: "https://idp.example/token", jwks_uri: "https://idp.example/jwks" }) });
    }
    if (path.endsWith("/draft")) {
      created = JSON.parse(String(init?.body));
      return json(createdDraft);
    }
    if (path.endsWith("/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test" });
    return json({ purpose: "CREATE", allowedProviderTypes: ["oidc"], status: "ACTIVE", draftCreated: false });
  });
  await act(async () => root.render(<App />)); await clickText("Next"); await clickText("Next");
  await fill("metadata-url", "https://idp.example/.well-known/openid-configuration");
  await fill("client-id", "app"); await fill("client-secret", "original-secret");
  await clickText("Next");
  expect(container.querySelector("#client-secret")?.matches(":disabled")).toBe(true);
  expect(container.querySelector("#metadata-url")?.matches(":disabled")).toBe(true);
  expect(button("metadata-mode-manual").matches(":disabled")).toBe(true);
  expect(button("metadata-source-document").matches(":disabled")).toBe(true);
  await act(async () => button("metadata-mode-manual").click());
  await act(async () => button("metadata-source-document").click());
  expect(container.querySelector("#issuer, #metadata-xml")).toBeNull();
  await act(async () => finishImport());
  await clickText("Create connection");
  expect(created?.oidc).toMatchObject({ clientId: "app", clientSecret: "original-secret" });
});

it("locks claim and identifier controls while saving the mapped draft", async () => {
  let finishCreate!: () => void;
  const pendingCreate = new Promise<void>(resolve => { finishCreate = resolve; });
  let created: DraftRequest | undefined;
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    if (path.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (path.includes("/registration/")) return json({ providerType: "saml", redirectUri: "https://login.example/callback", entityId: "urn:example:sp", temporaryTestCallback: false, metadataUrl: null });
    if (path.endsWith("/draft")) {
      created = JSON.parse(String(init?.body));
      await pendingCreate;
      return json(createdDraft);
    }
    if (path.endsWith("/test")) return json({ status: "TEST_STARTED", testUrl: "https://idp.example/test" });
    return json({ purpose: "CREATE", allowedProviderTypes: ["saml"], status: "ACTIVE", draftCreated: false,
      mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
        defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] });
  });
  await act(async () => root.render(<App />)); await clickText("Next"); await clickText("Next");
  await act(async () => button("metadata-mode-manual").click());
  await fill("entity-id", "https://idp.example/saml"); await fill("sso-url", "https://idp.example/sso");
  await editField("signing-certificate", "Y2VydA==");
  await clickText("Next");
  expect(container.querySelector("#rule-email")?.matches(":disabled")).toBe(false);
  expect(container.querySelector("#principal-type")?.matches(":disabled")).toBe(false);
  await clickText("Create connection");
  expect(container.querySelector("#rule-email")?.matches(":disabled")).toBe(true);
  expect(container.querySelector("#principal-type")?.matches(":disabled")).toBe(true);
  expect(container.querySelector("#nameid-format")?.matches(":disabled")).toBe(true);
  expect(created).toMatchObject({ saml: { principalType: "SUBJECT" }, mappers: [{ attributeName: "mail", userAttribute: "email" }] });
  await act(async () => finishCreate());
  expect(container.textContent).toContain("Test the connection");
  expect(button("run-probe-1").disabled).toBe(false);
});

it("offers optional provisioning after single sign-on activates", async () => {
  const session = await openDraft("CREATE", "oidc", true,
    { available: true, run: 2, verdict: "STABLE_CONFIRMED", subjectStable: true, sameUser: true, recordedAt: now },
    { organizationScoped: true, provisioningOffered: true });
  expect(container.querySelector(".sso-provisioning")).toBeNull();
  await act(async () => button("activate").click());
  expect(session.activation()).toEqual({ acceptUntestedRisk: false });
  expect(container.querySelector(".sso-provisioning h2")?.textContent).toBe("Provisioning (optional)");
  await clickText("Skip");
  expect(container.querySelector(".sso-provisioning")).toBeNull();
  expect(container.textContent).toContain("Single sign-on activated");
  expect(vi.mocked(fetch).mock.calls.some(([path]) => String(path).endsWith("/session/provisioning"))).toBe(false);
});

it("an add-provisioning link shows only the provisioning step for the existing connection", async () => {
  const requested: { path: string; init?: RequestInit }[] = [];
  const context: SetupContext = {
    purpose: "PROVISION", organizationScoped: true, organizationDisplayName: "Acme", allowedProviderTypes: ["saml"],
    canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
    status: "ACTIVE", draftCreated: false, provisioningOffered: true, provisioningEnabled: false, provisioningScopes: ["get:users", "post:users"],
    branding: { name: "Acme", accent: "#004488", introduction: "Acme IT asks you to connect your directory." },
  };
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    requested.push({ path: input, init });
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/session")) return json(context);
    if (input.endsWith("/session/activity")) return new Response(null, { status: 204 });
    if (input.endsWith("/session/provisioning")) return json({ connectionId: "scim-id", scimBaseUrl: "https://sso.example/scim/v2",
      token: "p1.provisioning-token", expiresAt: now + 7200 });
    throw new Error(`Unexpected setup request: ${input}`);
  }));
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain("Add provisioning");
  expect(container.textContent).toContain("Acme IT asks you to connect your directory.");
  expect(container.textContent).not.toContain("(optional)");
  expect([...container.querySelectorAll("button")].some(item => item.textContent === "Skip")).toBe(false);
  expect(container.querySelector('[data-testid="next"]')).toBeNull();
  await clickText("Turn on provisioning");
  expect(container.textContent).toContain("https://sso.example/scim/v2");
  expect(container.textContent).toContain("p1.provisioning-token");
  const setupMutations = requested.filter(({ path, init }) => path.includes("/session/") && init?.method === "POST");
  expect(setupMutations.map(({ path }) => path.split("/").at(-1))).toEqual(["activity", "provisioning"]);
  expect(new Headers(setupMutations.at(-1)?.init?.headers).get("X-IDP-Setup-CSRF")).toBe("csrf");
});

it.each([
  { purpose: "CREATE", provisioningWithdrawn: true, expected: "Provisioning offer withdrawn" },
  { purpose: "PROVISION", provisioningEnabled: true, expected: "Provisioning was set up for this connection." },
])("shows read-only provisioning status after $purpose completes", async ({ expected, ...provisioning }) => {
  const fetcher = vi.fn(async (input: string) => {
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/session")) return json({ status: "ACTIVATED", draftCreated: false, allowedProviderTypes: [],
      provisioningOffered: false, ...provisioning });
    throw new Error(`Unexpected setup request: ${input}`);
  });
  vi.stubGlobal("fetch", fetcher);
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain(expected);
  if (provisioning.purpose === "CREATE") expect(container.textContent).toContain("Single sign-on activated");
  expect(container.textContent).not.toContain("Turn on provisioning");
  expect(fetcher.mock.calls.some(([url]) => url.endsWith("/session/activity"))).toBe(false);
});

it("shows the issuer's login-page button and display name instead of asking for them", async () => {
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    if (input.endsWith("/exchange")) return json({ csrfToken: "csrf", expiresAt: now + 3600 });
    if (input.endsWith("/session")) return json({ purpose: "CREATE", organizationScoped: true, organizationDisplayName: "Acme",
      allowedProviderTypes: ["oidc"], status: "ACTIVE", connectionDisplayName: "Acme Workforce", showOnLoginPage: true });
    if (input.includes("/registration/")) return json({ providerType: "oidc", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    throw new Error(`Unexpected setup request: ${input}`);
  }));
  await act(async () => root.render(<App />));
  expect(container.textContent).toContain("Shown as \u201cAcme Workforce\u201d when Keycloak knows the organization.");
  await act(async () => button("next").click()); await act(async () => button("next").click());
  expect(container.querySelector('[data-testid="display-name"]')).toBeNull();
});
