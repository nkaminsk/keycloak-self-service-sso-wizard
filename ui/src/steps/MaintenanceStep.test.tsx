import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SetupContext, TargetInspection } from "../api";
import { emptyMaintenance, selectedMaintenance } from "../maintenance";
import { MaintenanceStep } from "./MaintenanceStep";

let root: Root;
let container: HTMLDivElement;
const certificate = (status: string, index: number) => ({ fingerprint: `${index}`, notBefore: 1, notAfter: 9_999_999_999, status });
const base: TargetInspection = { providerType: "saml", displayName: "Existing", enabled: true, status: "READY", drift: false,
  credentialPresent: { signingCertificate: true }, clientSecretRotationSupported: false, certificateChangesSupported: true,
  certificates: [certificate("CURRENT", 0)], endpoints: {}, mappers: [],
  maintenanceCapabilities: ["CERTIFICATE_ADD", "CERTIFICATE_REPLACE", "CERTIFICATE_RETIRE"] };
const context: SetupContext = { purpose: "MAINTAIN", organizationScoped: true, allowedProviderTypes: ["saml"],
  canChooseOrganization: false, canChooseExistingIdentityProvider: false, canEditAlias: false,
  status: "ACTIVE", draftCreated: false, maintenanceCapabilities: base.maintenanceCapabilities };

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  container = document.createElement("div"); document.body.append(container); root = createRoot(container);
});
afterEach(async () => { await act(async () => root.unmount()); container.remove(); vi.unstubAllGlobals(); });

async function show(target: TargetInspection, certificateOperation: "" | "ADD" | "REPLACE" | "RETIRE" = "") {
  await act(async () => root.render(<MaintenanceStep context={context} target={target}
    data={{ ...emptyMaintenance(target), certificateOperation, certificates: "A".repeat(120) }}
    update={vi.fn()} correcting={false} replaceCredential={false} errors={{}} />));
  return [...container.querySelectorAll<HTMLOptionElement>('#maintenance-certificate-operation option')]
    .filter(option => !option.disabled).map(option => option.value);
}

it("keeps backchannel logout owner-managed when editing or recovering SAML maintenance", async () => {
  const target = { ...base, backchannelLogoutOwnerManaged: true };
  const data = selectedMaintenance(target, { endpoints: { singleSignOnServiceUrl: "https://idp.example/sso",
    singleLogoutServiceUrl: "https://idp.example/logout" } });
  await act(async () => root.render(<MaintenanceStep context={{ ...context, maintenanceCapabilities: ["ENDPOINTS"] }}
    target={target} data={data} update={vi.fn()} correcting replaceCredential={false} errors={{}} />));
  expect(container.querySelector("#maintenance-singleSignOnServiceUrl")).not.toBeNull();
  expect(container.querySelector("#maintenance-singleLogoutServiceUrl")).toBeNull();
  expect(container.textContent).toContain("backchannel logout");
  expect(data.selectedEndpoints).toEqual(["singleSignOnServiceUrl"]);
});

describe("certificate operation choices", () => {
  it("hides ADD at five old certificates but keeps REPLACE and RETIRE", async () => {
    expect(await show({ ...base, certificates: Array.from({ length: 5 }, (_, index) => certificate("CURRENT", index)) }))
      .toEqual(["", "REPLACE", "RETIRE"]);
  });
  it("hides RETIRE without a currently valid old certificate, while REPLACE remains usable", async () => {
    expect(await show({ ...base, status: "MISSING_CERTIFICATE", certificates: [] })).toEqual(["", "ADD", "REPLACE"]);
    expect(await show({ ...base, status: "NO_CURRENT_CERTIFICATE", certificates: [certificate("EXPIRED", 0)] }))
      .toEqual(["", "ADD", "REPLACE"]);
  });
  it("offers all three with mixed current and expired old certificates", async () => {
    expect(await show({ ...base, status: "CERTIFICATE_ATTENTION", certificates: [certificate("CURRENT", 0), certificate("EXPIRED", 1)] }))
      .toEqual(["", "ADD", "REPLACE", "RETIRE"]);
  });
  it("shows a recovered pending ADD as unavailable without erasing the selection", async () => {
    const target = { ...base, certificates: Array.from({ length: 5 }, (_, index) => certificate("CURRENT", index)) };
    expect(await show(target, "ADD")).toEqual(["", "REPLACE", "RETIRE"]);
    expect(container.querySelector<HTMLSelectElement>('#maintenance-certificate-operation')?.value).toBe("ADD");
    expect(container.textContent).toContain("Pending certificate operation no longer available");
  });
  it("shows no certificate menu when existing trust is unparseable", async () => {
    expect(await show({ ...base, status: "INVALID_CERTIFICATE", certificates: [] })).toEqual([]);
    expect(container.textContent).toContain("Certificate changes unavailable");
  });
});


it("names maintenance help and associates invalid selected endpoints with their error", async () => {
  const scoped = { ...context, maintenanceCapabilities: ["ENDPOINTS" as const] };
  const target = { ...base, providerType: "oidc" as const };
  await act(async () => root.render(<MaintenanceStep context={scoped} target={target}
    data={{ ...emptyMaintenance(target), selectedEndpoints: ["tokenUrl"] }} update={vi.fn()} correcting={false}
    replaceCredential={false} errors={{ tokenUrl: "Use an allowed token URL" }} />));
  const help = container.querySelector<HTMLButtonElement>('button[aria-label="About tested connection updates"]');
  const input = container.querySelector<HTMLInputElement>('#maintenance-tokenUrl')!;
  expect(input.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(input.getAttribute("aria-describedby")!)?.textContent).toBe("Use an allowed token URL");
  expect(help).not.toBeNull();
  expect(help?.type).toBe("button");
});

it("labels maintenance mapping direction and keeps locked mapping errors attached to an available selection", async () => {
  const scoped: SetupContext = { ...context, maintenanceCapabilities: ["PROFILE_MAPPINGS"], mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false, defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] };
  await act(async () => root.render(<MaintenanceStep context={scoped} target={base} data={{ ...emptyMaintenance(base), selectedMapperTargets: ["email"], mappers: [{ userAttribute: "email", attributeName: "mail" }] }} update={vi.fn()} correcting={false} replaceCredential={false} errors={{ "mapper-email": "Choose the allowed source." }} />));
  expect(container.textContent).toContain("Provider source");
  expect(container.textContent).toContain("Keycloak user field");
  const selection = container.querySelector<HTMLInputElement>("#maintenance-mapper-email-select")!;
  expect(selection).not.toBeNull(); expect(selection.disabled).toBe(false);
  expect(document.getElementById(selection.getAttribute("aria-describedby")!)?.textContent).toBe("Choose the allowed source.");
});
