import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApiError, type AdminApi } from "./api";
import { ProvisioningWorkspace } from "./ProvisioningWorkspace";

afterEach(cleanup);
const connection = (id: string, state: string, version = 1) => ({ id, organizationId: "org", targetProviderId: null, clientId: null, state, usersAllowed: true, groupsAllowed: false, externalIdIsBrokerSubject: false, version });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(yes => { resolve = yes; });
  return { promise, resolve };
}

it("issues a DRAFT discovery credential before activation and then enables writes", async () => {
  let state = connection("draft-1", "DRAFT");
  const issueCredential = vi.fn().mockResolvedValue({ id: "issued", secret: "draft-secret", expiresAt: 1800000000 });
  const changeConnection = vi.fn(async () => { state = connection("draft-1", "ACTIVE", 2); return state; });
  const api = {
    listConnections: vi.fn(async () => [state]), listProviders: vi.fn().mockResolvedValue([]),
    listCredentials: vi.fn().mockResolvedValue([]), issueCredential, changeConnection,
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(await screen.findByRole("button", { name: "Manage connection draft-1" }));
  expect(screen.getByText(/DRAFT.*discovery/i)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Issue credential" }));
  expect(await screen.findByText("draft-secret")).toBeInTheDocument();
  expect(issueCredential).toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "I have saved the secret" }));
  await user.click(screen.getByRole("button", { name: "Activate" }));
  expect(changeConnection).toHaveBeenCalledWith("org", "draft-1", "activate", 1);
  expect(await screen.findByText(/ACTIVE.*writes/i)).toBeInTheDocument();
});

it("creates realm-wide connections only for a realm-wide identity provider", async () => {
  const createConnection = vi.fn().mockResolvedValue(connection("realm-1", "DRAFT"));
  const api = {
    listConnections: vi.fn().mockResolvedValue([]),
    listProviders: vi.fn().mockResolvedValue([{ id: "p1", alias: "acme-sso", displayName: "Acme SSO" }]),
    listCredentials: vi.fn().mockResolvedValue([]), createConnection,
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProvisioningWorkspace api={api} />);
  expect(await screen.findByRole("heading", { name: "Realm-wide provisioning connections" })).toBeInTheDocument();
  await user.click(screen.getByText("Create provisioning connection"));
  await user.click(screen.getByRole("button", { name: "Create connection" }));
  expect(createConnection).not.toHaveBeenCalled();
  expect(screen.getAllByText("Select the realm-wide identity provider this connection belongs to.").length).toBeGreaterThan(0);
  await user.selectOptions(screen.getByRole("combobox", { name: /Realm-wide identity provider/ }), "p1");
  await user.click(screen.getByRole("button", { name: "Create connection" }));
  expect(createConnection).toHaveBeenCalledTimes(1);
  expect(createConnection.mock.calls[0][0]).toBeUndefined();
  expect(createConnection.mock.calls[0][1]).toMatchObject({ targetProviderInternalId: "p1" });
  expect(createConnection.mock.calls[0][1]).not.toHaveProperty("organizationId");
  expect(api.listProviders).toHaveBeenCalledWith(undefined, 0, expect.any(Number));
});

it("can abandon a draft after issuing its discovery credential", async () => {
 let state = connection("directory", "DRAFT");
 const credential = { id: "discovery", expiresAt: 1800000000, revoked: false };
 let issued = false;
 const changeConnection = vi.fn(async () => state = connection("directory", "DISABLED", 2));
 const api = { listConnections: async () => [state], listProviders: async () => [],
   listCredentials: async () => issued ? [credential] : [],
   issueCredential: async () => { issued = true; return { ...credential, secret: "draft-secret" }; },
   changeConnection } as unknown as AdminApi;
 const user = userEvent.setup();
 render(<ProvisioningWorkspace api={api} organizationId="org" />);
 await user.click(await screen.findByRole("button", { name: "Manage connection directory" }));
 await user.click(screen.getByRole("button", { name: "Issue credential" }));
 expect(await screen.findByText("draft-secret")).toBeVisible();
 await user.click(screen.getByRole("button", { name: "I have saved the secret" }));
 await user.click(screen.getByRole("button", { name: "Disable" }));
 const confirmation = await screen.findByRole("dialog", { name: "Disable provisioning?" });
 expect(confirmation).toHaveTextContent("Directory ID: directory");
 expect(confirmation).toHaveTextContent("No identity provider");
 expect(changeConnection).not.toHaveBeenCalled();
 await user.click(within(confirmation).getByRole("button", { name: "Disable permanently" }));
 expect(await screen.findByText("Connection disabled.")).toBeVisible();
 expect(changeConnection).toHaveBeenCalledExactlyOnceWith("org", "directory", "disable", 1);
 expect(screen.getByText(/discovery · Retired/)).toBeVisible();
 expect(screen.queryByRole("button", { name: "Activate" })).not.toBeInTheDocument();
});

it("continues cleanup with the returned version and can resume after the owner rate limit", async () => {
 let state = connection("directory", "ACTIVE");
 const complete = deferred<ReturnType<typeof connection>>();
 const changeConnection = vi.fn()
   .mockImplementationOnce(async () => state = connection("directory", "DISABLING", 2))
   .mockRejectedValueOnce(new AdminApiError("rate limit", 429))
   .mockImplementationOnce(() => complete.promise);
 const api = { listConnections: async () => [state], listProviders: async () => [],
   listCredentials: async () => [{ id: "discovery", expiresAt: 1800000000, revoked: false }],
   changeConnection } as unknown as AdminApi;
 const user = userEvent.setup();
 render(<ProvisioningWorkspace api={api} organizationId="org" />);
 await user.click(await screen.findByRole("button", { name: "Manage connection directory" }));
 await user.click(screen.getByRole("button", { name: "Disable" }));
 await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Disable permanently" }));
 expect(await screen.findByRole("alert")).toHaveTextContent(/Wait 60 seconds, then retry/);
 expect(changeConnection.mock.calls).toEqual([["org", "directory", "disable", 1], ["org", "directory", "disable", 2]]);
 expect(screen.getByRole("button", { name: "Issue credential" })).toBeDisabled();
 expect(screen.getByText(/discovery · Retired/)).toBeVisible();
 expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
 expect(screen.queryByText("Connection disabled.")).not.toBeInTheDocument();
 await user.click(screen.getByRole("button", { name: "Resume disable" }));
 expect(changeConnection.mock.lastCall).toEqual(["org", "directory", "disable", 2]);
 await act(async () => complete.resolve(state = connection("directory", "DISABLED", 3)));
 expect(await screen.findByText("Connection disabled.")).toBeVisible();
 expect(screen.getByText(/discovery · Retired/)).toBeVisible();
});

it("shows a disabled connection as terminal with no activation or credential actions", async () => {
  const api = {
    listConnections: vi.fn().mockResolvedValue([connection("disabled", "DISABLED")]),
    listProviders: vi.fn().mockResolvedValue([]),
    listCredentials: vi.fn().mockResolvedValue([]), issueCredential: vi.fn(),
  } as unknown as AdminApi;
  render(<ProvisioningWorkspace api={api} organizationId="org" />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Manage connection disabled" }));
  expect(screen.getByRole("button", { name: "Issue credential" })).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Activate" })).not.toBeInTheDocument();
  expect(screen.getByText(/credentials have been retired/i)).toBeInTheDocument();
  expect(api.issueCredential).not.toHaveBeenCalled();
});

it("does not display connection A credentials under connection B after out-of-order responses", async () => {
  const old = deferred<{ id: string; expiresAt: number; revoked: boolean }[]>();
  const newer = deferred<{ id: string; expiresAt: number; revoked: boolean }[]>();
  const api = {
    listConnections: vi.fn().mockResolvedValue([connection("A", "ACTIVE"), connection("B", "ACTIVE")]),
    listProviders: vi.fn().mockResolvedValue([]),
    listCredentials: vi.fn((_: string, id: string) => id === "A" ? old.promise : newer.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(await screen.findByRole("button", { name: "Manage connection A" }));
  await user.click(screen.getByRole("button", { name: "Manage connection B" }));
  await act(async () => newer.resolve([{ id: "B-secret", expiresAt: 1800000000, revoked: false }]));
  expect(screen.getByText(/B-secret/)).toBeInTheDocument();
  await act(async () => old.resolve([{ id: "A-secret", expiresAt: 1800000000, revoked: false }]));
  expect(screen.getByText(/B-secret/)).toBeInTheDocument();
  expect(screen.queryByText(/A-secret/)).not.toBeInTheDocument();
});
it("reveals a credential only in the creation dialog and clears it on dismissal", async () => {
  const api = {
    listConnections: vi.fn().mockResolvedValue([{ id: "connection", organizationId: "org", targetProviderId: null, clientId: null, state: "ACTIVE", usersAllowed: true, groupsAllowed: false, externalIdIsBrokerSubject: false, version: 1 }]),
    listProviders: vi.fn().mockResolvedValue([]),
    listCredentials: vi.fn().mockResolvedValue([]),
    issueCredential: vi.fn().mockResolvedValue({ id: "credential", secret: "one-time-secret", expiresAt: 1800000000 }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(await screen.findByRole("button", { name: "Manage connection connection" }));
  await user.click(await screen.findByRole("button", { name: "Issue credential" }));
  expect(await screen.findByText("one-time-secret")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "I have saved the secret" }));
  expect(screen.queryByText("one-time-secret")).not.toBeInTheDocument();
});


it("requires a provider for broker subjects and corrects the linked error on selection", async () => {
  const api = { listConnections: vi.fn().mockResolvedValue([]), listProviders: vi.fn().mockResolvedValue([{ id: "idp", alias: "SSO" }]), createConnection: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(screen.getByText("Create provisioning connection"));
  await user.click(screen.getByRole("checkbox", { name: "External ID is the broker subject" }));
  await user.click(screen.getByRole("button", { name: "Create connection" }));
  expect(api.createConnection).not.toHaveBeenCalled();
  const field = screen.getByRole("combobox", { name: /Existing organization identity provider/ });
  expect(field).toHaveAttribute("aria-invalid", "true");
  await user.selectOptions(field, "idp"); expect(field).not.toHaveAttribute("aria-invalid", "true");
});
it("requires Users for group membership and lets the owner correct the scope before creating", async () => {
  const createConnection = vi.fn().mockResolvedValue(connection("new", "DRAFT"));
  const api = { listConnections: vi.fn().mockResolvedValue([]), listProviders: vi.fn().mockResolvedValue([]), createConnection } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await screen.findByText("No provisioning connections.");
  await user.click(screen.getByText("Create provisioning connection"));
  const users = screen.getByRole("checkbox", { name: "Users" });
  await user.click(users); await user.click(screen.getByRole("checkbox", { name: "Groups" }));
  await user.click(screen.getByRole("button", { name: "Create connection" }));
  expect(createConnection).not.toHaveBeenCalled();
  expect(users).toHaveAttribute("aria-invalid", "true");
  expect(users).toHaveAccessibleDescription(/Users.*required.*group.*member/i);
  await user.click(users);
  expect(users).not.toHaveAttribute("aria-invalid", "true");
  await user.click(screen.getByRole("button", { name: "Create connection" }));
  expect(createConnection).toHaveBeenCalledWith("org", expect.objectContaining({ usersAllowed: true, groupsAllowed: true }));
});
it("explains invalid credential lifetimes at the field without issuing credentials", async () => {
  const api = { listConnections: vi.fn().mockResolvedValue([connection("A", "ACTIVE")]), listProviders: vi.fn().mockResolvedValue([]), listCredentials: vi.fn().mockResolvedValue([]), issueCredential: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(await screen.findByRole("button", { name: "Manage connection A" }));
  const field = screen.getByRole("spinbutton", { name: "Credential lifetime (days)" });
  await user.clear(field); await user.type(field, "367"); await user.click(screen.getByRole("button", { name: "Issue credential" }));
  expect(api.issueCredential).not.toHaveBeenCalled(); expect(field).toHaveAttribute("aria-invalid", "true");
});

it("blocks an overlong client internal ID before creating a connection", async () => {
  const api = { listConnections: vi.fn().mockResolvedValue([]), listProviders: vi.fn().mockResolvedValue([]), createConnection: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(screen.getByText("Create provisioning connection"));
  const field = screen.getByRole("textbox", { name: /Native service-account client ID/ }); await user.type(field, "a".repeat(37));
  await user.click(screen.getByRole("button", { name: "Create connection" })); expect(api.createConnection).not.toHaveBeenCalled(); expect(field).toHaveAttribute("aria-invalid", "true"); expect(field).toHaveAccessibleDescription(/at most 36 characters/);
});


it("retains recovery ownership and offers disable instead of activation or credential issuance", async () => {
  const api = { listConnections: vi.fn().mockResolvedValue([connection("broken", "RECOVERY_REQUIRED", 3)]), listProviders: vi.fn().mockResolvedValue([]), listCredentials: vi.fn().mockResolvedValue([]), changeConnection: vi.fn().mockRejectedValue(new Error("blocked")) } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProvisioningWorkspace api={api} organizationId="org" />);
  await user.click(await screen.findByRole("button", { name: "Manage connection broken" }));
  expect(screen.queryByRole("button", { name: "Activate" })).not.toBeInTheDocument();
  expect(screen.getByText(/native.*binding.*missing|binding.*reconcile/i)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Issue credential" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Disable / reconcile" }));
  expect(api.changeConnection).not.toHaveBeenCalled();
  await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Disable permanently" }));
  expect(api.changeConnection).toHaveBeenCalledWith("org", "broken", "disable", 3);
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(screen.queryByText("Connection disabled.")).not.toBeInTheDocument();
});

it("identifies the provider and organization before retirement and distinguishes unbound directories", async () => {
 const rows = [
   { ...connection("bound-directory", "ACTIVE"), targetProviderId: "provider" },
   connection("static-west", "ACTIVE"), connection("static-east", "ACTIVE"),
 ];
 const api = { listConnections: async () => rows, listProviders: async () => [{ id: "provider", alias: "northstar", displayName: "Northstar Directory" }],
   changeConnection: vi.fn() } as unknown as AdminApi;
 const user = userEvent.setup();
 render(<ProvisioningWorkspace api={api} organizationId="org" organizationName="Northstar Engineering" />);
 const listing = await screen.findByRole("region", { name: "Provisioning connections" });
 for (const [index, row] of rows.entries()) {
   const record = (await within(listing).findByRole("button", { name: `Manage connection ${row.id}` })).closest(".sso-record") as HTMLElement;
   const provider = index ? "No identity provider" : "Northstar Directory";
   expect(record).toHaveTextContent(provider);
   expect(record).toHaveTextContent("Northstar Engineering");
   await user.click(within(record).getByRole("button", { name: "Disable" }));
   const confirm = screen.getByRole("dialog", { name: "Disable provisioning?" });
   for (const detail of [provider, "Northstar Engineering", row.id, "permanently", "organization and group access"]) expect(confirm).toHaveTextContent(detail);
   await user.keyboard("{Escape}");
   expect(api.changeConnection).not.toHaveBeenCalled();
 }
});
