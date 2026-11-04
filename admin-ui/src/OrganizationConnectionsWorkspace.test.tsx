import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApiError, type AdminApi } from "./api";
import { OrganizationConnectionsWorkspace } from "./OrganizationConnectionsWorkspace";

afterEach(cleanup);
it("labels other associations with their known organization name and native ID", async () => {
  const api = fixture(), user = userEvent.setup();
  vi.mocked(api.listOrganizations).mockResolvedValue([org, { id: "org-b", name: "Beta", domains: [] }]);
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={vi.fn()} />);
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  expect(await screen.findByText("Beta · org-b")).toBeInTheDocument();
});
it("keeps the selection open after an organization authorization error", async () => {
  const api = fixture(), user = userEvent.setup();
  vi.mocked(api.listOrganizations).mockResolvedValue([org, { id: "org-b", name: "Beta", domains: [] }]);
  vi.mocked(api.listConnections).mockResolvedValue({ items: [{ id: "single", alias: "Customer SSO", providerType: "oidc", organizationIds: ["org-a"], shared: false, updateAllowed: true, enabled: true, linkOrganizationsAllowed: true }], total: 1, first: 0, max: 20 });
  api.addConnectionOrganizations = vi.fn().mockRejectedValue(new AdminApiError("private server details", 403));
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={vi.fn()} />);
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  await user.click(await screen.findByRole("button", { name: "Add organizations to Customer SSO" }));
  await user.click(await screen.findByRole("checkbox", { name: "Beta" }));
  await user.click(screen.getByRole("button", { name: "Add selected organizations" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("You do not have permission for this action.");
  expect(screen.getByRole("checkbox", { name: "Beta" })).toBeChecked();
  expect(screen.queryByText("private server details")).not.toBeInTheDocument();
  expect(api.listConnections).toHaveBeenCalledTimes(1);
});
it("adds chosen organizations without resending existing associations and refreshes the table", async () => {
  const api = fixture(), user = userEvent.setup();
  vi.mocked(api.listOrganizations).mockResolvedValue([org, { id: "org-b", name: "Beta", domains: [] }]);
  vi.mocked(api.listConnections).mockResolvedValue({ items: [{ id: "single", alias: "Customer SSO", providerType: "oidc", organizationIds: ["org-a"], shared: false, updateAllowed: true, enabled: true, linkOrganizationsAllowed: true }], total: 1, first: 0, max: 20 });
  api.addConnectionOrganizations = vi.fn().mockResolvedValue({ id: "single", alias: "Customer SSO", providerType: "oidc", organizationIds: ["org-a", "org-b"], shared: true, updateAllowed: true, enabled: true, linkOrganizationsAllowed: true });
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={vi.fn()} />);
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  await user.click(await screen.findByRole("button", { name: "Add organizations to Customer SSO" }));
  expect(await screen.findByRole("checkbox", { name: "Acme" })).toBeDisabled();
  expect(screen.getByRole("checkbox", { name: "Acme" })).toBeChecked();
  await user.click(screen.getByRole("checkbox", { name: "Beta" }));
  await user.click(screen.getByRole("button", { name: "Add selected organizations" }));
  expect(api.addConnectionOrganizations).toHaveBeenCalledWith("single", ["org-b"]);
  expect(await screen.findByRole("status")).toHaveTextContent("Organizations added.");
  await waitFor(() => expect(api.listConnections).toHaveBeenCalledTimes(2));
});
it("lets an owner browse realm connections when realm-wide invitations are disabled", async () => {
  const api = fixture();
  vi.mocked(api.listConnections).mockResolvedValue({ items: [{ id: "realm-connection", alias: "Read-only realm SSO", providerType: "oidc", organizationIds: [], shared: false, enabled: true, updateAllowed: false }], total: 1, first: 0, max: 20 });
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled={false} allowRealmWide={false} canBrowseRealm onNew={vi.fn()} onUpdate={vi.fn()} />);
  expect(await screen.findByText("Read-only realm SSO")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Create setup link" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Create link to update/ })).not.toBeInTheDocument();
  expect(api.listOrganizations).not.toHaveBeenCalled();
});
it("provides a bordered back action from realm-only connections to the organization list", async () => {
  const api = fixture(), user = userEvent.setup();
  vi.mocked(api.listConnections).mockResolvedValue({ items: [{ id: "realm-connection", alias: "Realm SSO", providerType: "oidc", organizationIds: [], shared: false, enabled: true, updateAllowed: false }], total: 1, first: 0, max: 20 });
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide={false} canBrowseRealm onNew={vi.fn()} onUpdate={vi.fn()} />);
  await screen.findByRole("button", { name: "View connections for Acme" });
  await user.click(screen.getByRole("button", { name: "Connections without an organization" }));
  expect(await screen.findByText("Realm SSO")).toBeInTheDocument();
  const back = screen.getByRole("button", { name: "Back to organizations" });
  expect(back).toBeVisible();
  expect(back).toHaveClass("pf-m-secondary");
  await user.click(back);
  expect(await screen.findByRole("button", { name: "View connections for Acme" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Connections without an organization" })).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Existing SSO connections" })).not.toBeInTheDocument();
});
const org = { id: "org-a", name: "Acme", domains: [] };
function fixture() {
  return { listOrganizations: vi.fn().mockResolvedValue([org]), listConnections: vi.fn().mockResolvedValue({ items: [
    { id: "shared", alias: "shared-sso", displayName: "Shared SSO", providerType: "oidc", organizationIds: ["org-a", "org-b"], shared: true, enabled: true, updateAllowed: false },
    { id: "single", alias: "customer-sso", providerType: "saml", organizationIds: ["org-a"], shared: false, enabled: true, updateAllowed: true },
  ], total: 2, first: 0, max: 20 }) } as unknown as AdminApi;
}
it("browses organization IDs and all their connections without a global scope dropdown", async () => {
  const api = fixture(), user = userEvent.setup(), onUpdate = vi.fn();
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={onUpdate} />);
  expect(screen.queryByRole("combobox", { name: "Connection scope" })).not.toBeInTheDocument();
  expect(await screen.findByText("org-a")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "View connections for Acme" }));
  expect(await screen.findByText("Shared SSO")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "About update permission for Shared SSO" }));
  expect(screen.getByRole("tooltip")).toHaveTextContent("Updates affect multiple organizations");
  expect(screen.queryByRole("button", { name: "View setup links" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Create link to update Shared SSO" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create link to update customer-sso" }));
  expect(onUpdate).toHaveBeenCalledWith(expect.objectContaining({ id: "single", organizationId: "org-a" }), org);
  expect(api.listConnections).toHaveBeenCalledWith({ organizationId: "org-a", first: 0, max: 20, search: "" });
});
it("searches organizations on the server and continues to the next page", async () => {
  const api = fixture(), user = userEvent.setup();
  vi.mocked(api.listOrganizations).mockImplementation(async (first = 0, max = 20, search) => search ? [{ ...org, name: "Found", id: "found" }] : Array.from({ length: first ? 1 : max }, (_, i) => ({ ...org, id: `org-${first + i}`, name: `Org ${first + i}` })));
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={vi.fn()} />);
  await user.click(await screen.findByRole("button", { name: "Next organizations" }));
  expect(await screen.findByText("org-20")).toBeInTheDocument();
  await user.type(screen.getByRole("textbox", { name: "Search organizations" }), "Found");
  await user.click(screen.getByRole("button", { name: "Search organizations" }));
  expect(await screen.findByText("found")).toBeInTheDocument();
  expect(api.listOrganizations).toHaveBeenLastCalledWith(0, 20, "Found");
});
it("does not show a previous organization's connections after navigating back", async () => {
  const api = fixture(), user = userEvent.setup();
  let resolve!: (value: Awaited<ReturnType<AdminApi["listConnections"]>>) => void;
  vi.mocked(api.listConnections).mockReturnValue(new Promise(r => { resolve = r; }));
  render(<OrganizationConnectionsWorkspace api={api} organizationsEnabled allowRealmWide onNew={vi.fn()} onUpdate={vi.fn()} />);
  await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
  await user.click(screen.getByRole("button", { name: "Back to organizations" }));
  await act(async () => resolve({ items: [{ id: "late", alias: "Late connection", providerType: "oidc", organizationIds: [org.id], shared: false, enabled: true, updateAllowed: true }], total: 1, first: 0, max: 20 }));
  await waitFor(() => expect(screen.queryByText("Late connection")).not.toBeInTheDocument());
  expect(screen.getByRole("button", { name: "View connections for Acme" })).toBeInTheDocument();
});
