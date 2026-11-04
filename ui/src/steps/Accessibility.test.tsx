import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { MetadataStep } from "./MetadataStep";
import { MappersStep } from "./MappersStep";
import { ActivateStep } from "./ActivateStep";
import { emptyWizardData } from "../wizard";
import type { StepProps } from "./StepProps";

it.each(["metadata", "mapping", "activation"])("associates every invalid %s control with its error", async (step) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const errors = step === "metadata"
    ? { metadataXml: "Invalid document", entityId: "Invalid issuer", ssoUrl: "Invalid endpoint", signingCertificate: "Invalid certificate" }
    : step === "mapping"
      ? { principalAttribute: "Missing attribute", nameIdPolicyFormat: "Invalid format", "mapper-0": "Incomplete mapping" }
      : { acceptUntestedRisk: "Accept the risk" };
  const props = { data: { ...emptyWizardData, principalType: "ATTRIBUTE" }, errors,
    context: { organizationScoped: true, allowedDomains: ["one.test", "two.test"] }, update: vi.fn() } as unknown as StepProps;
  try {
    await act(async () => root.render(step === "metadata" ? <MetadataStep {...props} metadataMode="manual" /> : step === "mapping" ? <MappersStep {...props} /> : <ActivateStep {...props} />));
    const ids = step === "metadata" ? ["entity-id", "sso-url", "signing-certificate"]
      : step === "mapping" ? ["principal-attribute", "nameid-format", "mapper-0-attribute", "mapper-0-user"]
        : ["accept-untested-risk"];
    for (const id of ids) {
      const input = host.querySelector<HTMLElement>(`#${id}`);
      expect(input, id).not.toBeNull();
      expect(input!.getAttribute("aria-invalid"), id).toBe("true");
      const description = input!.getAttribute("aria-describedby");
      expect(description, id).toBeTruthy();
      for (const describedId of description!.split(/\s+/)) {
        expect(document.getElementById(describedId)?.textContent, `${id}: ${describedId}`).toBeTruthy();
      }
    }
  } finally {
    await act(async () => root.unmount());
    host.remove();
    vi.unstubAllGlobals();
  }
});


it.each(["metadata", "mapping"])("offers named supplemental help alongside visible %s instructions", async (step) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host);
  const root = createRoot(host);
  const props = { data: emptyWizardData, errors: {}, context: {}, update: vi.fn() } as unknown as StepProps;
  try {
    await act(async () => root.render(step === "metadata" ? <MetadataStep {...props} metadataMode="manual" /> : <MappersStep {...props} />));
    const help = host.querySelector<HTMLButtonElement>(`button[aria-label="About ${step === "metadata" ? "identity provider metadata" : "mapping sources and targets"}"]`);
    expect(help).not.toBeNull();
    expect(help?.type).toBe("button");
    expect(host.querySelectorAll("p").length).toBeGreaterThan(0);
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});


it.each(["saml", "oidc"] as const)("explains the %s identity or client authentication decision", async providerType => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const props = { data: { ...emptyWizardData, providerType }, errors: {}, context: {}, update: vi.fn() } as unknown as StepProps;
  try {
    await act(async () => root.render(providerType === "saml" ? <MappersStep {...props} /> : <MetadataStep {...props} metadataMode="manual" />));
    expect(host.querySelector(`button[aria-label="About ${providerType === "saml" ? "user identity source" : "OIDC client authentication"}"]`)).not.toBeNull();
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it("keeps client authentication help beside its visible label and a visible description", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<MetadataStep metadataMode="manual" data={{ ...emptyWizardData, providerType: "oidc" }} errors={{}} context={{} as StepProps["context"]} update={vi.fn()} />));
    const help = host.querySelector('button[aria-label="About OIDC client authentication"]')!;
    expect(help.closest('.pf-v5-c-form__group-label')?.textContent).toContain("Client authentication");
    expect(host.querySelector('#client-auth-method-description')?.textContent).toContain("provider");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});


it.each([
  ["CREATE", "oidc", "client secret", "application password"],
  ["ROTATE_CREDENTIALS", "oidc", "client secret", "application password"],
  ["CREATE", "saml", "SAML signing certificate", "public certificate"],
  ["ROTATE_CREDENTIALS", "saml", "SAML signing certificate", "public certificate"],
] as const)("explains %s %s credentials without nesting help inside a label", async (purpose, providerType, label, explanation) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const props = { data: { ...emptyWizardData, providerType }, errors: {}, context: { purpose }, update: vi.fn() } as unknown as StepProps;
  try {
    await act(async () => root.render(<MetadataStep {...props} metadataMode="manual" />));
    expect(host.querySelector("label button")).toBeNull();
    const help = host.querySelector<HTMLButtonElement>(`button[aria-label="About ${label}"]`)!;
    expect(help).not.toBeNull();
    await act(async () => help.click());
    expect(host.querySelector('[role="tooltip"]')?.textContent).toContain(explanation);
    if (providerType === "saml") expect(host.querySelector('[role="tooltip"]')?.textContent).toContain("never a private key");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it.each(["oidc", "saml"] as const)("marks actual %s automatic and manual controls as required", async providerType => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const props = { data: { ...emptyWizardData, providerType }, errors: {}, context: {}, update: vi.fn() } as unknown as StepProps;
  try {
    await act(async () => root.render(<MetadataStep {...props} metadataMode="automatic" metadataSource="url" />));
    expect(host.querySelector<HTMLInputElement>("#metadata-url")?.required).toBe(true);
    expect(host.querySelector("#issuer, #sso-url")).toBeNull();
    await act(async () => root.render(<MetadataStep {...props} metadataMode="manual" />));
    for (const id of providerType === "oidc" ? ["issuer", "authorization-url", "token-url", "jwks-url", "client-id", "client-secret"] : ["entity-id", "sso-url", "signing-certificate"]) {
      expect(host.querySelector<HTMLInputElement>(`#${id}`)?.required, id).toBe(true);
    }
    expect(host.querySelector<HTMLInputElement>("#userinfo-url")?.required ?? false).toBe(false);
    expect(host.querySelector("#display-name")?.closest("details")?.open).toBe(false);
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});
