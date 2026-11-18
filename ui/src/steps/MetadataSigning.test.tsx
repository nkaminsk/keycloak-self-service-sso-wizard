import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { MetadataStep } from "./MetadataStep";
import { buildCreatePayload, buildRotationPayload, emptyWizardData } from "../wizard";
import { validateIdentityProviderStep } from "../validation";
import type { DraftRequest, SetupContext } from "../api";

const metadata = (choice: string) => `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/saml">
  <IDPSSODescriptor WantAuthnRequestsSigned="${choice}"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>Y2VydA==</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/sso"/>
  </IDPSSODescriptor></EntityDescriptor>`;

it.each(["manual", "true", "1"])("submits native request signing from the %s control", async choice => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  let submitted: DraftRequest | undefined;
  function Form() {
    const [data, update] = useState({ ...emptyWizardData,
      metadataXml: choice === "manual" ? "" : metadata(choice) });
    return <><MetadataStep metadataMode="manual" context={{ purpose: "CREATE" } as SetupContext} data={data} errors={{}}
      update={patch => update(previous => ({ ...previous, ...patch }))} />
      <button data-submit-fixture onClick={() => { submitted = buildCreatePayload(data); }}>Submit fixture</button></>;
  }
  try {
    await act(async () => root.render(<Form />));
    const control = host.querySelector<HTMLInputElement>("#sign-authn-requests");
    expect(control).not.toBeNull();
    expect(host.querySelector(`label[for="${control!.id}"]`)?.textContent).toContain("Sign authentication requests");
    if (choice === "manual") {
      expect(control!.checked).toBe(false);
      await act(async () => control!.click());
    } else {
      expect(control!.disabled).toBe(true);
    }
    expect(control!.checked).toBe(true);
    await act(async () => host.querySelector<HTMLButtonElement>("button[data-submit-fixture]")!.click());
    expect(submitted?.saml?.signAuthnRequests).toBe(true);
    expect(submitted?.saml).not.toHaveProperty("privateKey");
  } finally {
    await act(async () => root.unmount());
    host.remove();
    vi.unstubAllGlobals();
  }
});

it("rejects a malformed signing requirement before creating a draft", () => {
  expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml: metadata("yes") })).toHaveProperty("metadataXml");
  for (const value of ["true", "1", "false", "0"]) {
    expect(validateIdentityProviderStep({ ...emptyWizardData, metadataXml: metadata(value) })).toEqual({});
  }
});

it.each(["", '<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/other"/>'])(
  "submits the explicit logout URL alongside imported metadata for server reconciliation", logout => {
    const metadataXml = metadata("false").replace("</IDPSSODescriptor>", logout + "</IDPSSODescriptor>");
    const data = { ...emptyWizardData, metadataXml, sloUrl: " https://idp.example/logout " };
    expect(buildCreatePayload(data).saml).toMatchObject({ metadataXml, singleLogoutServiceUrl: "https://idp.example/logout" });
    expect(buildCreatePayload({ ...data, sloUrl: "" }).saml?.singleLogoutServiceUrl).toBeUndefined();
    expect(validateIdentityProviderStep({ ...data, sloUrl: "bad url" })).toHaveProperty("sloUrl");
  });

it("keeps request-signing configuration outside the credential-only payload", () => {
  const data = { ...emptyWizardData, signAuthnRequests: true, signingCertificate: "Y2VydA==" };
  expect(buildRotationPayload("saml", data)).toEqual({ providerType: "saml", rotation: { signingCertificates: ["Y2VydA=="] } });
});
