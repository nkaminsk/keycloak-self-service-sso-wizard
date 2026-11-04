import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApi } from "./api";
import { CreateLinkModal } from "./CreateLinkModal";
import { LinksView } from "./LinksView";
import { OrganizationWorkspace } from "./OrganizationWorkspace";
import { blankPolicy } from "./profilePolicy";

afterEach(cleanup);
const organizations = [{ id: "org", name: "Customer", domains: ["example.com"] }];
const preview = (name = "Realm policy") => ({ profileId: "policy", profileRevision: 2, policyHash: "frozen-hash", ttlSeconds: 604800,
  policy: { ...blankPolicy(), requireTwoSuccessfulTests: true, maintenanceCapabilities: ["DISPLAY_NAME"], branding: { ...blankPolicy().branding, name } } });
function apiMock() {
  return { listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }), listOrganizations: vi.fn().mockResolvedValue(organizations),
    listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }),
    getAccess: vi.fn().mockResolvedValue({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: false }),
    listProfiles: vi.fn().mockResolvedValue([{ id: "policy", name: "Realm policy", enabled: true, revision: 2 }]),
    previewProfile: vi.fn().mockResolvedValue(preview()), previewDefaultProfile: vi.fn().mockResolvedValue(preview()),
    listRotationTargets: vi.fn().mockResolvedValue([{ id: "native", alias: "Native", providerType: "oidc" }]),
    inspectTarget: vi.fn().mockResolvedValue({ providerType: "oidc", displayName: "Native", enabled: true, status: "READY", drift: false,
      credentialPresent: {}, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: {}, mappers: [], maintenanceCapabilities: [] }),
    createLink: vi.fn<AdminApi["createLink"]>().mockResolvedValue({ id: "issued", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1800000000, expiresAt: 1800604800 }) };
}

it.each(["CREATE", "ROTATE_CREDENTIALS", "MAINTAIN"])("issues owner %s with no organizations using native realm scope", async purpose => {
  const api = apiMock(); const created = vi.fn(); const user = userEvent.setup();
  render(<CreateLinkModal mode={purpose === "CREATE" ? "new" : "update"} api={api as unknown as AdminApi} organizations={[]} allowRealmWide onCreated={created} onClose={vi.fn()} />);
  if (purpose === "CREATE") expect(screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" })).toBeChecked();
  else expect(screen.getByRole("option", { name: "Realm Connection (no orgs)" })).toBeInTheDocument();
  if (purpose !== "CREATE") await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "native");
  if (purpose === "MAINTAIN") {
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "policy");
    await screen.findByText(/Allowed updates: Edit display name/);
    expect(api.previewProfile).toHaveBeenLastCalledWith("policy", expect.objectContaining({ purpose: "MAINTAIN", requireTwoSuccessfulTests: true }));
    expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeDisabled();
  } else if (purpose === "CREATE") {
    await screen.findByRole("heading", { name: /Realm policy.*revision 2/ });
    await user.click(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" }));
  }
  if (purpose !== "CREATE") expect(screen.getByRole("combobox", { name: "Existing connection" })).toHaveValue("native");
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(created).toHaveBeenCalled());
  const request = api.createLink.mock.calls[0][0] as Record<string, unknown>;
  expect(request.organizationId).toBeUndefined();
  expect(request.allowedDomains).toBeUndefined();
  if (purpose !== "CREATE") expect(request.targetIdentityProviderId).toBe("native");
  if (purpose === "MAINTAIN") expect(request).toMatchObject({ purpose, profileId: "policy", profileRevision: 2, requireTwoSuccessfulTests: true });
});

it.each([
  { platformOwner: true, realmWideAllowed: true, organizationsEnabled: false, expected: true },
  { platformOwner: true, realmWideAllowed: false, organizationsEnabled: false, expected: false },
  { platformOwner: false, realmWideAllowed: false, organizationsEnabled: true, expected: false },
])("uses effective realm authority in the parent screen: %j", async ({ expected, ...access }) => {
  const api = apiMock(); api.getAccess.mockResolvedValue(access); const user = userEvent.setup();
  render(<LinksView api={api as unknown as AdminApi} realm="application" serverBaseUrl="https://sso.example" />);
  if (!access.organizationsEnabled && !access.realmWideAllowed) {
    expect(await screen.findByRole("textbox", { name: "Search connections" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create setup link" })).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "Create setup link" })).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "Realm Connection (no orgs)" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Setup links" })).toBeEnabled();
    await waitFor(() => expect(api.listConnections).toHaveBeenCalledWith({ realmOnly: true, first: 0, max: 20, search: "" }));
    return;
  }
  await user.click(await screen.findByRole("button", { name: "Create setup link" }));
  expect(!!screen.queryByRole("checkbox", { name: "Realm Connection (no orgs)" })).toBe(expected);
  if (expected) expect(screen.queryByText(/Prepare a customer organization first/)).not.toBeInTheDocument();
});

it("defaults owners to realm scope even when organizations are available", () => {
  render(<CreateLinkModal api={apiMock() as unknown as AdminApi} organizations={organizations} allowRealmWide onCreated={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" })).toBeChecked();
});

it("ignores an older realm target response after organization selection", async () => {
  let resolveRealm!: (value: unknown) => void; const old = new Promise(resolve => { resolveRealm = resolve; });
  const api = apiMock(); api.listRotationTargets = vi.fn((org?: string) => org ? Promise.resolve([{ id: "org-target", alias: "Organization target", providerType: "oidc", organizationId: org }]) : old) as typeof api.listRotationTargets;
  const user = userEvent.setup();
  render(<CreateLinkModal mode="update" api={api as unknown as AdminApi} organizations={organizations} allowRealmWide onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("option", { name: "Customer" });
  await user.selectOptions(screen.getByRole("combobox", { name: "Find connections in" }), "org");
  await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "org-target");
  await act(async () => resolveRealm([{ id: "realm-target", alias: "Old realm target", providerType: "oidc" }]));
  expect(screen.queryByRole("option", { name: "Old realm target (OIDC)" })).not.toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Existing connection" })).toHaveValue("org-target");
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ targetIdentityProviderId: "org-target" }));
});

it("ignores an older realm profile preview after organization selection", async () => {
  let resolveRealm!: (value: unknown) => void; const old = new Promise(resolve => { resolveRealm = resolve; });
  const api = { ...apiMock(), previewDefaultProfile: vi.fn((request?: { organizationId?: string }) => request?.organizationId ? Promise.resolve(preview("Organization policy")) : old) };
  const user = userEvent.setup();
  render(<CreateLinkModal api={api as unknown as AdminApi} organizations={organizations} allowRealmWide onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.click(await screen.findByRole("checkbox", { name: "Customer" }));
  await screen.findByRole("heading", { name: /Organization policy.*revision 2/ });
  await act(async () => resolveRealm(preview("Stale realm policy")));
  expect(screen.queryByRole("heading", { name: /Stale realm policy.*revision 2/ })).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { name: /Organization policy.*revision 2/ })).toBeInTheDocument();
});

it("discards realm authority from a previous API while a new realm is being authorized", async () => {
  let resolveOld!: (value: unknown) => void; const old = new Promise(resolve => { resolveOld = resolve; });
  const oldApi = { ...apiMock(), getAccess: vi.fn().mockReturnValue(old) };
  const nextApi = apiMock(); nextApi.getAccess.mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true });
  const user = userEvent.setup();
  const view = render(<LinksView api={oldApi as unknown as AdminApi} realm="old" serverBaseUrl="https://sso.example" />);
  view.rerender(<LinksView api={nextApi as unknown as AdminApi} realm="new" serverBaseUrl="https://sso.example" />);
  await act(async () => resolveOld({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: false }));
  await user.click(await screen.findByRole("button", { name: "Create setup link" }));
  expect(screen.queryByRole("option", { name: "Realm Connection (no orgs)" })).not.toBeInTheDocument();
});

it("blocks a realm CREATE profile that requires organization domain proof", async () => {
  const value = preview(); value.policy.domains.verificationRequired = true;
  const api = apiMock(); api.previewDefaultProfile.mockResolvedValue(value); const user = userEvent.setup();
  render(<CreateLinkModal api={api as unknown as AdminApi} organizations={[]} allowRealmWide onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("heading", { name: /Realm policy.*revision 2/ });
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(screen.getByRole("link", { name: /Edit and save this profile without retired DNS rules/ })).toBeInTheDocument();
  expect(api.createLink).not.toHaveBeenCalled();
});

it("keeps searchable notification history without exposing domain tools", async () => {
  expect(blankPolicy()).not.toHaveProperty("provisioning");
  const api = new AdminApi("https://sso.example", "application", { updateToken: vi.fn(), token: "token" } as never);
  for (const method of ["createConnection", "changeConnection", "listCredentials", "issueCredential", "rotateCredential", "revokeCredential"]) expect(api).not.toHaveProperty(method);
  const historyApi = {
    listOrganizations: vi.fn(async (_first: number, _max: number, search: string) => search ? [{ id: "later", name: "Later customer", domains: [] }] : organizations),
    listIntegrationEvents: vi.fn().mockResolvedValue([]), listDeliveries: vi.fn().mockResolvedValue([]),
    outboxStatus: vi.fn().mockResolvedValue({ pending: 0, retrying: 0, leased: 0, delivered: 0, failed: 0, expired: 0, oldestOutstandingAt: null, policy: { historyDays: 30, expiryDays: 7 } }),
    listDomains: vi.fn(),
  };
  const user = userEvent.setup();
  render(<OrganizationWorkspace api={historyApi as unknown as AdminApi} organizations={organizations} />);
  expect(screen.queryByRole("button", { name: "SCIM provisioning" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Domains" })).not.toBeInTheDocument();
  expect(await screen.findByRole("heading", { name: "Recent events" })).toBeVisible();
  await user.type(screen.getByRole("textbox", { name: "Search organizations for notification history organization" }), "Later");
  await screen.findByRole("option", { name: "Later customer" });
  await user.selectOptions(screen.getByRole("combobox", { name: "Notification history organization" }), "later");
  await waitFor(() => expect(historyApi.listIntegrationEvents).toHaveBeenLastCalledWith("later"));
  expect(screen.getByRole("combobox", { name: "Notification history organization" })).toHaveValue("later");
  expect(historyApi.listOrganizations).toHaveBeenLastCalledWith(0, 20, "Later");
  expect(historyApi.listDomains).not.toHaveBeenCalled();
});

it.each(["verificationRequired", "routingPublicationAllowed"])("requires a profile revision without retired %s rules before new issuance", async rule => {
  const value = preview(); value.policy.domains[rule as keyof typeof value.policy.domains] = true;
  const api = apiMock(); api.previewDefaultProfile.mockResolvedValue(value); const user = userEvent.setup();
  render(<CreateLinkModal api={api as unknown as AdminApi} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("heading", { name: /Realm policy.*revision 2/ });
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(screen.getByRole("link", { name: /Edit and save this profile without retired DNS rules/ })).toBeInTheDocument();
  expect(api.createLink).not.toHaveBeenCalled();
});
