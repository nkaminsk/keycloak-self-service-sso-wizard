import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { MappersStep } from "./MappersStep";
import { emptyWizardData, type WizardData } from "../wizard";
import type { StepProps } from "./StepProps";
import type { MappingRule } from "../api";

it("keeps required mappings visible and locked without a remove control", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<MappersStep {...({ data: { ...emptyWizardData, mappers: [{ attributeName: "mail", userAttribute: "email" }] }, errors: {}, update: vi.fn(), context: { mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false, defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] } } as unknown as StepProps)} />));
    expect(host.querySelector('section[aria-label="Email mapping"]')?.textContent).toContain("Email mapping");
    expect(host.querySelector('button[aria-label="Remove Email mapping"]')).toBeNull();
    expect(host.querySelector('#rule-email-include')).toBeNull();
    const help = host.querySelector<HTMLButtonElement>('button[aria-label="About Email mapping rules"]')!;
    expect(help.closest("label")).toBeNull();
    expect(host.textContent).not.toContain("Required mappings and locked fields");
    expect(host.querySelector<HTMLInputElement>("#rule-email")!.disabled).toBe(true);
    expect(host.querySelector("input#rule-email-target")).toBeNull();
    expect(host.querySelector("#rule-email-target")!.textContent).toBe("email");
    await act(async () => help.click());
    expect(host.querySelector('[role="tooltip"]')?.textContent).toContain("cannot be omitted");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it.each(["oidc", "saml"] as const)("adds and removes approved custom %s mappings independently of required fields", async providerType => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const rules: MappingRule[] = [
    { id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
      defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "mail" }, saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } },
    { id: "employee", label: "Employee ID", target: "employeeId", required: false, sourceEditable: true,
      defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "employeeNumber" }, saml: { kind: "SAML_ATTRIBUTE_FRIENDLY_NAME", name: "employeeNumber" } } },
    { id: "department", label: "Department", target: "department", required: false, sourceEditable: false,
      defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "dept" }, saml: { kind: "SAML_ATTRIBUTE_NAME", name: "dept" } } },
  ];
  let current: WizardData;
  function Harness() {
    const [data, setData] = useState<WizardData>({ ...emptyWizardData, providerType, mappers: [{ attributeName: "mail", userAttribute: "email" }] });
    current = data;
    return <MappersStep {...({ data, errors: {}, context: { mappingRules: rules }, update: (patch: Partial<WizardData>) => setData(previous => ({ ...previous, ...patch })) } as StepProps)} />;
  }
  const add = async (target: string) => {
    const picker = host.querySelector<HTMLSelectElement>('#add-mapping-field')!;
    await act(async () => { picker.value = target; picker.dispatchEvent(new Event("change", { bubbles: true })); });
    await act(async () => host.querySelector<HTMLButtonElement>('[data-testid="add-mapper"]')!.click());
  };
  try {
    await act(async () => root.render(<Harness />));
    expect(host.querySelector('#rule-employee')).toBeNull();
    expect(Array.from(host.querySelector<HTMLSelectElement>('#add-mapping-field')!.options, option => option.value)).toEqual(["", "employeeId", "department"]);
    await add("employeeId");
    expect(current!.mappers).toEqual([{ attributeName: "mail", userAttribute: "email" }, {
      name: "Employee ID", userAttribute: "employeeId", attributeName: "employeeNumber", sourceKind: providerType === "oidc" ? "OIDC_CLAIM" : "SAML_ATTRIBUTE_FRIENDLY_NAME",
    }]);
    expect(document.activeElement?.id).toBe("rule-employee");
    expect(host.querySelector('#rule-employee-target')!.textContent).toBe("employeeId");
    expect(Array.from(host.querySelector<HTMLSelectElement>('#add-mapping-field')!.options, option => option.value)).toEqual(["", "department"]);
    const employeeSource = host.querySelector<HTMLInputElement>('#rule-employee')!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(employeeSource, "connectionEmployeeId");
      employeeSource.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(current!.mappers.find(mapper => mapper.userAttribute === "employeeId")?.attributeName).toBe("connectionEmployeeId");
    await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Remove Employee ID mapping"]')!.click());
    expect(current!.mappers).toEqual([{ attributeName: "mail", userAttribute: "email" }]);
    expect(host.querySelector('#rule-employee')).toBeNull();
    await add("department");
    expect(document.activeElement?.id).toBe("rule-department-target");
    expect(host.querySelector<HTMLInputElement>('#rule-department')!.disabled).toBe(true);
    expect(host.querySelector<HTMLInputElement>('#rule-department')!.value).toBe("dept");
    await act(async () => host.querySelector<HTMLButtonElement>('button[aria-label="Remove Department mapping"]')!.click());
    await add("department");
    expect(host.querySelector<HTMLInputElement>('#rule-department')!.disabled).toBe(true);
    expect(current!.mappers.find(mapper => mapper.userAttribute === "department")?.attributeName).toBe("dept");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it("restores a missing required field with its approved locked source", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  function Harness() {
    const [data, setData] = useState<WizardData>({ ...emptyWizardData, providerType: "oidc", mappers: [] });
    return <MappersStep {...({ data, context: { mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false,
      defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "mail" } } }] }, errors: {}, update: (patch: Partial<WizardData>) => setData(previous => ({ ...previous, ...patch })) } as StepProps)} />;
  }
  try {
    await act(async () => root.render(<Harness />));
    expect(host.querySelectorAll('section[aria-label="Email mapping"]')).toHaveLength(1);
    const picker = host.querySelector<HTMLSelectElement>('#add-mapping-field')!;
    await act(async () => { picker.value = "email"; picker.dispatchEvent(new Event("change", { bubbles: true })); });
    await act(async () => host.querySelector<HTMLButtonElement>('[data-testid="add-mapper"]')!.click());
    expect(host.querySelector<HTMLInputElement>('#rule-email')!.value).toBe("mail");
    expect(host.querySelector<HTMLInputElement>('#rule-email')!.disabled).toBe(true);
    expect(host.querySelectorAll('section[aria-label="Email mapping"]')).toHaveLength(1);
    expect(host.querySelector('button[aria-label="Remove Email mapping"]')).toBeNull();
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it("discards a stale field choice when its protocol becomes unavailable", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const update = vi.fn();
  const props = { data: { ...emptyWizardData, providerType: "oidc", mappers: [] }, errors: {}, update,
    context: { mappingRules: [{ id: "employee", label: "Employee ID", target: "employeeId", required: false, sourceEditable: true,
      defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "employeeNumber" } } }] } } as unknown as StepProps;
  try {
    await act(async () => root.render(<MappersStep {...props} />));
    const picker = host.querySelector<HTMLSelectElement>('#add-mapping-field')!;
    expect(picker).not.toBeNull();
    await act(async () => { picker.value = "employeeId"; picker.dispatchEvent(new Event("change", { bubbles: true })); });
    await act(async () => root.render(<MappersStep {...props} data={{ ...props.data, providerType: "saml" }} />));
    expect(host.querySelector<HTMLSelectElement>('#add-mapping-field')!.value).toBe("");
    expect(host.querySelector<HTMLButtonElement>('[data-testid="add-mapper"]')!.disabled).toBe(true);
    expect(host.querySelector('#rule-employee')).toBeNull();
    expect(update).not.toHaveBeenCalled();
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it.each([{ mappingRules: [] }, { mappingRules: [{ id: "employee", label: "Employee ID", target: "employeeId", required: false, sourceEditable: true,
  defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "employeeNumber" } } }] }] as { mappingRules: MappingRule[] }[])("disables adding when no approved fields remain: %j", async ({ mappingRules }) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<MappersStep {...({ data: { ...emptyWizardData, providerType: "oidc", mappers: mappingRules.map(rule => ({ userAttribute: rule.target, attributeName: "employeeNumber" })) },
      context: { mappingRules }, errors: {}, update: vi.fn() } as unknown as StepProps)} />));
    expect(host.querySelector('#add-mapping-field')).not.toBeNull();
    expect(host.querySelector<HTMLSelectElement>('#add-mapping-field')!.disabled).toBe(true);
    expect(host.querySelector<HTMLButtonElement>('[data-testid="add-mapper"]')!.disabled).toBe(true);
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it.each([false, true])("shows visible mapping direction and associated identity errors with policy=%s", async policy => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const props = { data: { ...emptyWizardData, principalType: "ATTRIBUTE", principalAttribute: "", mappers: [{ attributeName: "", userAttribute: "email" }] },
    errors: { principalAttribute: "Choose a stable identity attribute.", nameIdPolicyFormat: "Choose a stable format.", "mapper-0": "Enter a source." }, update: vi.fn(),
    context: policy ? { mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: true,
      defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] } : {} } as unknown as StepProps;
  try {
    await act(async () => root.render(<MappersStep {...props} />));
    expect(host.textContent).toContain("Provider source"); expect(host.textContent).toContain("Keycloak user field");
    expect([...host.querySelectorAll("h3")].some(heading => heading.textContent === "Identify returning users")).toBe(true);
    for (const id of ["principal-attribute", "nameid-format", policy ? "rule-email" : "mapper-0-attribute"]) {
      const input = host.querySelector(`#${id}`)!;
      expect(input.getAttribute("aria-invalid"), id).toBe("true");
      const describedBy = input.getAttribute("aria-describedby")!;
      expect(describedBy.split(" ").some(description => host.querySelector(`#${description}`)?.textContent?.includes(id === "principal-attribute" ? "Choose a stable identity" : id === "nameid-format" ? "Choose a stable format" : "Enter a source")), id).toBe(true);
    }
    expect(host.querySelector('button[aria-label="About mapping sources and targets"]')?.closest(".sso-section-heading")).not.toBeNull();
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it("lets a SAML customer choose a named identity attribute separately from profile mappings", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  function Harness() {
    const [data, setData] = useState<WizardData>({ ...emptyWizardData });
    return <MappersStep {...({ data, errors: {}, update: (patch: Partial<WizardData>) => setData(current => ({ ...current, ...patch })) } as StepProps)} />;
  }
  try {
    await act(async () => root.render(<Harness />));
    const source = host.querySelector<HTMLSelectElement>('[aria-label="User identity source"]');
    expect(source).not.toBeNull();
    expect(Array.from(source!.options, option => option.value)).toEqual(["SUBJECT", "ATTRIBUTE", "FRIENDLY_ATTRIBUTE"]);
    expect(host.querySelector('[aria-label="Identity attribute"]')).toBeNull();
    await act(async () => { source!.value = "FRIENDLY_ATTRIBUTE"; source!.dispatchEvent(new Event("change", { bubbles: true })); });
    expect(host.querySelector('[aria-label="Identity attribute"]')).not.toBeNull();
    expect(host.textContent).toContain("stable");
    expect(host.querySelectorAll('[aria-label="SAML attribute name or friendly name"]')).toHaveLength(3);
  } finally {
    await act(async () => root.unmount());
    host.remove();
    vi.unstubAllGlobals();
  }
});


it("keeps the stable unique account identifier requirement visible for policy-controlled SAML mappings", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  const props = { data: { ...emptyWizardData, providerType: "saml" }, errors: {}, update: vi.fn(),
    context: { mappingRules: [{ id: "email", label: "Email", target: "email", required: true, sourceEditable: false,
      defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "mail" } } }] } } as unknown as StepProps;
  try {
    await act(async () => root.render(<MappersStep {...props} />));
    expect(host.querySelector('[role="tooltip"]')).toBeNull();
    const instructions = [...host.querySelectorAll("p")].map(item => item.textContent).join(" ");
    expect(instructions).toMatch(/unique.*account/i);
    expect(instructions).toMatch(/stable.*sign-in/i);
    expect(instructions).toMatch(/profile mappings.*do not change.*account identifier/i);
    expect(host.querySelector<HTMLButtonElement>('button[aria-label="About user identity source"]')?.getAttribute("aria-expanded")).toBe("false");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});
