import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi } from "./api";
import { CreateLinkModal } from "./CreateLinkModal";
import { blankPolicy } from "./profilePolicy";
import { LinksView } from "./LinksView";

afterEach(cleanup);
const organizations = [{ id: "org", name: "Acme", domains: [] }];
it("keeps the real configured default label while previewing a different profile", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  const profile = (id: string, revision: number) => ({ profileId: id, profileRevision: revision, policy: blankPolicy(), policyHash: "hash", ttlSeconds: 604800 });
  api.previewDefaultProfile = vi.fn().mockResolvedValue(profile("a", 1));
  vi.mocked(api.listProfiles).mockResolvedValue([{ id: "a", name: "Profile A", revision: 1, version: 0, enabled: true }, { id: "b", name: "Profile B", revision: 2, version: 0, enabled: true }]);
  vi.mocked(api.previewProfile).mockResolvedValue(profile("b", 2));
  render(<CreateLinkModal api={api} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("option", { name: "Use default: Profile A" });
  await user.selectOptions(screen.getByRole("combobox", { name: "Setup profile" }), "b");
  await screen.findByRole("heading", { name: /Identity provider setup.*revision 2/ });
  expect(screen.getByRole("option", { name: "Use default: Profile A" })).toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "Use default: Profile B" })).not.toBeInTheDocument();
});
it("keeps the submitted invitation form fixed and open while creation is pending", async () => {
  const api = fixtureApi(), user = userEvent.setup(), onClose = vi.fn(), onCreated = vi.fn();
  let resolve!: (value: Awaited<ReturnType<AdminApi["createLink"]>>) => void;
  vi.mocked(api.createLink).mockReturnValue(new Promise(r => { resolve = r; }));
  render(<CreateLinkModal api={api} organizations={organizations} onCreated={onCreated} onClose={onClose} />);
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalled());
  await user.keyboard("{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  expect(screen.getByRole("checkbox", { name: "Acme" })).toBeDisabled();
  await act(async () => resolve({ id: "issued", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1, expiresAt: 2 }));
  expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ id: "issued" }));
});
it("creates an invitation to update a selected connection from the creation toggle", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  render(<CreateLinkModal api={api} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("radio", { name: "Set up a new connection" })).toBeChecked();
  await user.click(screen.getByRole("radio", { name: "Update an existing connection" }));
  const picker = await screen.findByRole("combobox", { name: "Existing connection" });
  expect(picker).toHaveValue("");
  await user.selectOptions(picker, "chosen");
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ purpose: "ROTATE_CREDENTIALS", targetIdentityProviderId: "chosen" })));
});
function fixtureApi() {
  return {
    getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }),
    listLinks: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 50 }),
    listOrganizations: vi.fn().mockResolvedValue(organizations),
    listConnections: vi.fn().mockResolvedValue({ items: [
      { id: "first", alias: "First", providerType: "oidc", organizationIds: ["org"], shared: false, enabled: true, updateAllowed: true },
      { id: "chosen", alias: "Chosen", providerType: "oidc", organizationIds: ["org"], shared: false, enabled: true, updateAllowed: true },
    ], total: 2, first: 0, max: 20 }),
    getTarget: vi.fn(async (id: string) => ({ id, alias: id === "chosen" ? "Chosen" : "First", providerType: "oidc", organizationId: "org" })),
    listRotationTargets: vi.fn().mockResolvedValue([
      { id: "first", alias: "First", providerType: "oidc", organizationId: "org" },
      { id: "chosen", alias: "Chosen", providerType: "oidc", organizationId: "org" },
    ]),
    listProfiles: vi.fn().mockResolvedValue([{ id: "policy", name: "Allowed edits", enabled: true, revision: 3 }]),
    inspectTarget: vi.fn().mockResolvedValue({ providerType: "oidc", displayName: "Chosen", enabled: true, status: "READY", credentialPresent: { clientSecret: true }, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: {}, mappers: [] }),
    previewProfile: vi.fn().mockResolvedValue({ profileId: "policy", profileRevision: 3, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["oidc"], maintenanceCapabilities: ["DISPLAY_NAME"], requireTwoSuccessfulTests: true, branding: { name: "Allowed edits" }, domains: { verificationRequired: false } } }),
    createLink: vi.fn().mockResolvedValue({ id: "link" }),
  } as unknown as AdminApi;
}

it("starts with organization browsing and prefills the unified form from a connection", async () => {
  const user = userEvent.setup(), api = fixtureApi();
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  expect(screen.queryByRole("combobox", { name: "Connection scope" })).not.toBeInTheDocument();
  await user.click(await screen.findByRole("button", { name: "Create setup link" }));
  expect(await screen.findByRole("dialog", { name: "Create setup link" })).toBeInTheDocument();
  expect(screen.getByRole("radio", { name: "Set up a new connection" })).toBeChecked();
  expect(screen.queryByRole("combobox", { name: "Existing connection" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  await user.click(await screen.findByRole("button", { name: "Create link to update Chosen" }));
  expect(await screen.findByRole("dialog", { name: "Create setup link" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Existing connection" })).toHaveValue("chosen"));
  expect(screen.getByRole("combobox", { name: "Find connections in" })).toHaveValue("org");
  expect(screen.queryByRole("checkbox", { name: "OIDC" })).not.toBeInTheDocument();
  expect(screen.getByRole("radio", { name: "Update an existing connection" })).toBeChecked();
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ purpose: "ROTATE_CREDENTIALS", targetIdentityProviderId: "chosen" })));
});

it("associates a bound connection with update validation errors", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.inspectTarget).mockResolvedValue({ providerType: "oidc", displayName: "Disabled", enabled: false, status: "DISABLED", drift: false, credentialPresent: {}, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: {}, mappers: [], maintenanceCapabilities: [] });
  render(<CreateLinkModal connection={{ id: "chosen", alias: "Disabled", providerType: "oidc", organizationId: "org" }} api={api} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
  await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "policy");
  await screen.findByText(/Current connection health: DISABLED/);
  await user.click(screen.getByRole("button", { name: "Create" }));
  const target = screen.getByRole("combobox", { name: "Existing connection" });
  expect(target).toHaveAttribute("aria-invalid", "true");
  expect(document.getElementById(target.getAttribute("aria-describedby")!)).toHaveTextContent("The existing connection is disabled.");
  expect(api.createLink).not.toHaveBeenCalled();
});

it("keeps link history separate from connection rows and focuses it after issuing an update", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.createLink).mockResolvedValue({ id: "issued", purpose: "ROTATE_CREDENTIALS", organizationId: "org", targetIdentityProviderAlias: "Chosen", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1, expiresAt: 2 });
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  await screen.findByRole("button", { name: "Create link to update Chosen" });
  expect(screen.queryByRole("button", { name: "Setup links for Chosen" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create link to update Chosen" }));
  await screen.findByRole("dialog", { name: "Create setup link" });
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Existing connection" })).toHaveValue("chosen"));
  await user.click(screen.getByRole("button", { name: "Create" }));
  await user.click(await screen.findByRole("button", { name: "Done" }));
  await waitFor(() => expect(api.listLinks).toHaveBeenLastCalledWith(0, 50, undefined, { organizationId: "org", connectionId: "chosen" }));
  expect(screen.getByRole("combobox", { name: "Filter links by organization" })).toHaveValue("org");
  expect(screen.getByText("Connection: Chosen")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Show all setup links" })).toBeInTheDocument();
});

it("shows a connection association and pending setup state in link history", async () => {
  const api = fixtureApi();
  vi.mocked(api.listLinks).mockResolvedValue({ items: [
    { id: "update", purpose: "MAINTAIN", targetIdentityProviderAlias: "customer-sso", connectionId: "native", organizationId: "org", organizationDisplayName: "Acme", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1, expiresAt: 2 },
    { id: "new", purpose: "CREATE", status: "ACTIVE", allowedProviderTypes: ["saml"], createdAt: 1, expiresAt: 2 },
  ], total: 2, first: 0, max: 50 });
  render(<LinksView initialSection="links" api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  expect(await screen.findByRole("columnheader", { name: "Connection" })).toBeInTheDocument();
  expect(screen.getByText("customer-sso")).toBeInTheDocument();
  expect(screen.getByText("Pending setup")).toBeInTheDocument();
});

it("resets history pagination when selecting an organization in setup links", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.listLinks).mockResolvedValue({ items: [{ id: "link", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1, expiresAt: 2 }], total: 101, first: 0, max: 50 });
  render(<LinksView initialSection="links" api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await user.click(await screen.findByRole("button", { name: "Go to next page" }));
  await waitFor(() => expect(api.listLinks).toHaveBeenCalledWith(50, 50, undefined));
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter links by organization" }), "org");
  await waitFor(() => expect(api.listLinks).toHaveBeenLastCalledWith(0, 50, undefined, { organizationId: "org" }));
  expect(screen.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
});

it("never shows another scope's history rows while a new scope is loading or fails", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.listOrganizations).mockResolvedValue([...organizations, { id: "other", name: "Other", domains: [] }]);
  let rejectOther!: (error: Error) => void;
  const other = new Promise<never>((_resolve, reject) => { rejectOther = reject; });
  vi.mocked(api.listLinks).mockImplementation((_first, _max, _status, filters) => filters?.organizationId === "other" ? other : Promise.resolve({
    items: [{ id: "old", targetIdentityProviderAlias: "old-connection", status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1, expiresAt: 2 }], total: 1, first: 0, max: 50,
  }));
  render(<LinksView initialSection="links" api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await screen.findByText("old-connection");
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter links by organization" }), "other");
  expect(screen.queryByText("old-connection")).not.toBeInTheDocument();
  await act(async () => rejectOther(new Error("unavailable")));
  await screen.findByText("Could not load setup links.");
  expect(screen.queryByText("old-connection")).not.toBeInTheDocument();
});

it("defaults an update link to credential-only authority pinned to the selected connection", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  render(<CreateLinkModal mode="update" api={api} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "chosen");
  expect(screen.getByRole("combobox", { name: "Allowed updates" })).toHaveValue("ROTATE_CREDENTIALS");
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalledWith({ purpose: "ROTATE_CREDENTIALS", targetIdentityProviderId: "chosen", expirationSeconds: 604800, requireTwoSuccessfulTests: false }));
});

it("keeps the chosen target when enabling profile-authorized updates and pins the strict policy", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  render(<CreateLinkModal mode="update" api={api} organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  const target = await screen.findByRole("combobox", { name: "Existing connection" });
  await user.selectOptions(target, "chosen");
  await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
  await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "policy");
  await screen.findByText(/Allowed updates: Edit display name/);
  expect(target).toHaveValue("chosen");
  expect(api.listRotationTargets).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalledWith({ purpose: "MAINTAIN", targetIdentityProviderId: "chosen", profileId: "policy", profileRevision: 3, expirationSeconds: 604800, requireTwoSuccessfulTests: true }));
});

it("offers provisioning for an existing connection without touching its single sign-on settings", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.createLink).mockResolvedValue({ id: "issued" } as never);
  render(<CreateLinkModal connection={{ id: "chosen", alias: "Chosen", providerType: "oidc", organizationId: "org" }} api={api}
    organizations={organizations} provisioningAvailable onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "PROVISION");
  expect(screen.queryByRole("checkbox", { name: "Include provisioning" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("checkbox", { name: "Read groups" }));
  await user.click(screen.getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.createLink).toHaveBeenCalled());
  const body = vi.mocked(api.createLink).mock.calls[0][0] as Record<string, unknown>;
  expect(body).toMatchObject({ purpose: "PROVISION", targetIdentityProviderId: "chosen",
    provisioning: { scopes: ["delete:users", "get:groups", "get:users", "patch:users", "post:users", "put:users"], tokenLifetimeDays: 365 } });
  expect(body).not.toHaveProperty("profileId");
});

it("does not offer adding provisioning when the server has it off", async () => {
  render(<CreateLinkModal connection={{ id: "chosen", alias: "Chosen", providerType: "oidc", organizationId: "org" }} api={fixtureApi()}
    organizations={organizations} onCreated={vi.fn()} onClose={vi.fn()} />);
  expect(screen.queryByRole("option", { name: "Add provisioning" })).not.toBeInTheDocument();
});

it("explains instead of offering provisioning twice to the same connection", async () => {
  const api = fixtureApi(), user = userEvent.setup();
  vi.mocked(api.getTarget).mockResolvedValue({ id: "chosen", alias: "Chosen", providerType: "oidc", organizationId: "org", provisioned: true });
  render(<CreateLinkModal connection={{ id: "chosen", alias: "Chosen", providerType: "oidc", organizationId: "org" }} api={api}
    organizations={organizations} provisioningAvailable onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "PROVISION");
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(await screen.findByRole("link", { name: /already has a provisioning record/i })).toBeVisible();
  expect(api.createLink).not.toHaveBeenCalled();
});
