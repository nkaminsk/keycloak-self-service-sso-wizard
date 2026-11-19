import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type Keycloak from "keycloak-js";
import { FocusedWorkspace } from "./FocusedWorkspace";
import { WorkspaceApi } from "./api";
import { blankPolicy } from "./profilePolicy";
const realm = { id: "realm-full-id", name: "customer", displayName: "Customer realm" };
const other = { id: "other-realm-id", name: "other", displayName: "Other realm" };
const org = { id: "org-full-id", name: "Acme", alias: "acme", realm };
const connection = { id: "native-one", alias: "same-alias", displayName: "Company SSO", providerType: "oidc", organizationIds: [org.id, "shared-org-id"], shared: true, updateAllowed: true, enabled: true, linkOrganizationsAllowed: true };
const link = { id: "link-full-id", status: "ACTIVE", targetIdentityProviderAlias: "Customer SSO", organizationIds: [org.id], allowedProviderTypes: ["oidc"], createdAt: 1800000000, expiresAt: 2800003600 };
const event = { id: "event-full-id", realm, organization: org, linkOrganizations: [org, { ...org, id: "shared-org-id", name: "Acme Europe" }], setupLinkId: link.id, connectionId: "connection-full-id", connectionAlias: "Customer SSO", actorId: "actor-full-id", eventType: "TEST_FAILED", outcome: "FAILED", errorCategory: "SUBJECT_MISMATCH", createdAt: 1800000000 };
const keycloak = { subject: "owner", token: "token", updateToken: vi.fn().mockResolvedValue(false) } as unknown as Keycloak;
function json(value: unknown) { return new Response(JSON.stringify(value)); }
function setup(linkExtra: Record<string, unknown> = {}) {
 const fetcher = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>(async (url: string) => {
  if (url.includes("/workspace/realms?")) return json({ items: [realm, other], total: 41, first: 0, max: 20 });
  if (url.includes("/workspace/organizations?")) return json({ items: [org], total: 1, first: 0, max: 20 });
  if (url.includes("/workspace/connections?")) return json({ items: [{ connection, realm, organizations: [org], organizationsEnabled: true }, { connection: { ...connection, id: "native-two", organizationIds: [], shared: false }, realm: other, organizations: [], organizationsEnabled: true }], total: 21, first: 0, max: 20 });
  if (url.includes("/workspace/links?")) return json({ items: [{ link: { ...link, ...linkExtra }, realm, organizations: [org] }], total: 21, first: 0, max: 20 });
  if (url.includes("/workspace/activity/")) return json({ event, deliveries: [], deliveryCorrelationAvailable: false });
  if (url.includes("/workspace/activity?")) return json({ items: [event], total: 21, first: 0, max: 20 });
  if (url.includes("/profiles/preview")) return json({ profileId: "default", profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: blankPolicy() });
  if (url.endsWith("/configuration")) return json({ schemaVersion: 1, keycloakVersion: "26.8.2", pluginVersion: "1.0-test", realmName: "customer", setupBaseUrl: "https://sso.test/setup", profileSettings: { completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }, notification: { configured: false, id: null, revision: 0, url: null, available: true }, deployment: { developmentMode: false, organizationsEnabled: true, publicHttps: true, sharedRateKeyConfigured: true, webhookEncryptionKeyConfigured: false, approvedNotificationOrigins: [], rates: { exchangePerMinute: 20, sessionPerMinute: 60 }, outbox: { historyDays: 30, expiryDays: 7, enabledTargetLimit: 1, totalTargetLimit: 20, workers: 2, cleanupBatch: 100, maxAttemptsPerRun: 100, runBudgetSeconds: 10, cleanupIntervalSeconds: 60, dispatchIntervalSeconds: 5 } } });
  if (url.endsWith("/access")) return json({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: true });
  if (url.includes("/organizations?") || url.includes("/profiles?")) return json([]);
  return json({});
 });
 vi.stubGlobal("fetch", fetcher);
 const api = new WorkspaceApi("https://sso.test", "master", keycloak);
 return { api, fetcher, view: render(<FocusedWorkspace api={api} keycloak={keycloak} serverBaseUrl="https://sso.test" />) };
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it("lets an instance administrator create a reusable profile without choosing a realm", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 let profiles: Record<string, unknown>[] = [];
 fetcher.mockImplementation(async (url: string, init?: RequestInit) => {
  if (url.endsWith("/workspace/access")) return json({ instanceAdmin: true });
  if (url.endsWith("/workspace/profiles/settings")) return json({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null });
  if (url.includes("/workspace/profiles?")) return json(profiles);
  if (url.endsWith("/workspace/profiles") && init?.method === "POST") {
   const body = JSON.parse(String(init.body));
   const value = { id: "shared-profile", name: body.name, scope: "INSTANCE", revision: 1, version: 0, enabled: true, policy: body.policy, policyHash: "hash" };
   profiles = [value]; return json(value);
  }
  return original(url);
 });
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Profiles" }));
 await screen.findByRole("heading", { name: "Instance profiles" });
 await user.click(screen.getByRole("button", { name: "New profile" }));
 const modal = screen.getByRole("dialog", { name: "New profile" });
 await user.type(within(modal).getByRole("textbox", { name: "Profile name" }), "Company SSO");
 await user.click(within(modal).getByRole("button", { name: "Save profile" }));
 await screen.findByRole("button", { name: "Edit Company SSO" });
 expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
 expect(fetcher.mock.calls.some(([url]) => url.includes("/workspace/realms?"))).toBe(false);
});

it("preserves the chosen realm across explicit configuration scopes and across Profiles and Settings", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async url => url.endsWith("/workspace/access") ? json({ instanceAdmin: true }) : url.endsWith("/profiles/settings") ? json({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }) : original(url));
 const user = userEvent.setup();
 await user.click(screen.getByRole("combobox", { name: "Realm" }));
 await user.click(await screen.findByRole("option", { name: /Customer realm/ }));
 await user.click(screen.getByRole("button", { name: "Profiles" }));
 await screen.findByRole("heading", { name: "Setup profiles" });
 await user.click(screen.getByRole("radio", { name: "Instance profiles" }));
 await screen.findByRole("heading", { name: "Instance profiles" });
 expect(screen.queryByRole("combobox", { name: "Realm" })).not.toBeInTheDocument();
 await user.click(screen.getByRole("button", { name: "Settings" }));
 await screen.findByRole("heading", { name: "Instance settings" });
 expect(screen.getByRole("radio", { name: "Instance settings" })).toBeChecked();
 await user.click(screen.getByRole("radio", { name: "Realm settings" }));
 expect(screen.getByRole("combobox", { name: "Realm" })).toHaveValue("Customer realm");
 await user.click(screen.getByRole("button", { name: "Profiles" }));
 expect(screen.getByRole("radio", { name: "Realm profiles" })).toBeChecked();
 expect(screen.getByRole("combobox", { name: "Realm" })).toHaveValue("Customer realm");
 await user.click(screen.getByRole("button", { name: "Clear realm" }));
 expect(screen.getByRole("radio", { name: "Realm profiles" })).toBeChecked();
 expect(screen.getByRole("combobox", { name: "Realm" })).toHaveValue("");
 expect(await screen.findByText("Choose a realm to manage its reusable setup profiles.")).toBeInTheDocument();
 expect(screen.queryByRole("heading", { name: "Instance profiles" })).not.toBeInTheDocument();
});

it("keeps realm owners in Realm mode and never loads instance profiles", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async url => url.endsWith("/workspace/access") ? json({ instanceAdmin: false }) : original(url));
 await userEvent.click(screen.getByRole("button", { name: "Profiles" }));
 expect(await screen.findByRole("radio", { name: "Instance profiles" })).toBeDisabled();
 expect(screen.getByRole("radio", { name: "Realm profiles" })).toBeChecked();
 await userEvent.click(screen.getByRole("radio", { name: "Instance profiles" }));
 await userEvent.click(screen.getByRole("button", { name: "Settings" }));
 expect(screen.getByRole("radio", { name: "Realm settings" })).toBeChecked();
 expect(fetcher.mock.calls.some(([url]) => url.includes("/workspace/profiles"))).toBe(false);
});

it("waits for configuration access before presenting an initial scope", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 let resolve!: (response: Response) => void;
 fetcher.mockImplementation(async url => url.endsWith("/workspace/access") ? new Promise<Response>(yes => { resolve = yes; }) : original(url));
 await userEvent.click(screen.getByRole("button", { name: "Profiles" }));
 expect(screen.getByRole("progressbar", { name: "Checking instance access" })).toBeInTheDocument();
 expect(screen.queryAllByRole("radio")).toHaveLength(0);
 expect(screen.queryByRole("combobox", { name: "Realm" })).not.toBeInTheDocument();
 await act(async () => resolve(json({ instanceAdmin: true })));
 expect(await screen.findByRole("radio", { name: "Instance profiles" })).toBeChecked();
 expect(screen.queryByRole("combobox", { name: "Realm" })).not.toBeInTheDocument();
});

it("opens the exact connection and realm from a global row with duplicate aliases", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async (url: string, init?: RequestInit) => {
  if (url.endsWith("/targets/native-two")) return json({ ...connection, id: "native-two", organizationIds: [] });
  if (url.endsWith("/idp-setup-links") && init?.method === "POST") return json({ ...link, setupUrl: "https://sso.test/setup/issued" });
  return original(url);
 });
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Connections" }));
 const grid = await screen.findByRole("grid", { name: "Existing SSO connections" });
 const row = within(grid).getByText("Other realm").closest("tr")!;
 await user.click(within(row).getByRole("button", { name: "Create update link" }));
 const modal = await screen.findByRole("dialog");
 expect(within(modal).getByRole("combobox", { name: "Realm" })).toHaveValue("Other realm");
 await waitFor(() => expect(within(modal).getByRole("combobox", { name: "Existing connection" })).toHaveValue("native-two"));
 await user.click(within(modal).getByRole("button", { name: "Create" }));
 await waitFor(() => expect(fetcher.mock.calls.some(([url, init]) => url === "https://sso.test/admin/realms/other/idp-setup-links" && init?.method === "POST")).toBe(true));
 const write = fetcher.mock.calls.find(([url, init]) => url === "https://sso.test/admin/realms/other/idp-setup-links" && init?.method === "POST")!;
 expect(JSON.parse(String(write[1]?.body))).toMatchObject({ purpose: "ROTATE_CREDENTIALS", targetIdentityProviderId: "native-two" });
 expect(JSON.parse(String(write[1]?.body))).not.toHaveProperty("organizationIds");
 expect(JSON.parse(String(write[1]?.body))).not.toHaveProperty("organizationId");
});

it("keeps Connections flat, sends server filters and pagination, and discards stale search responses", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 let resolve!: (response: Response) => void;
 fetcher.mockImplementation(async url => url.includes("/workspace/connections?") && url.includes("search=old") ? new Promise<Response>(yes => { resolve = yes; }) : original(url));
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Connections" }));
 await screen.findByRole("grid", { name: "Existing SSO connections" });
 await user.click(screen.getByRole("button", { name: "Next connections page" }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("first=20"));
 await user.click(screen.getByRole("combobox", { name: "Organization" }));
 await user.click(await screen.findByRole("option", { name: /Acme/ }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("organizationId=org-full-id"));
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("first=0");
 expect(screen.getByRole("grid", { name: "Existing SSO connections" })).toBeInTheDocument();
 fireEvent.change(screen.getByRole("textbox", { name: "Search connections" }), { target: { value: "old" } });
 await waitFor(() => expect(resolve).toBeDefined());
 fireEvent.change(screen.getByRole("textbox", { name: "Search connections" }), { target: { value: "new" } });
 expect(screen.queryByRole("grid", { name: "Existing SSO connections" })).not.toBeInTheDocument();
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("search=new"));
 await act(async () => resolve(json({ items: [{ connection: { ...connection, displayName: "Stale connection" }, realm, organizations: [], organizationsEnabled: true }], total: 1, first: 0, max: 20 })));
 expect(screen.queryByText("Stale connection")).not.toBeInTheDocument();
 await user.click(screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("realmOnly=true"));
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).not.toContain("organizationId=");
 expect(fetcher.mock.calls.some(([url]) => url.includes("/connections?") && !url.includes("/workspace/"))).toBe(false);
 await user.click(screen.getByRole("button", { name: "Clear filters" }));
 expect(screen.getByRole("textbox", { name: "Search connections" })).toHaveValue("");
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).not.toMatch(/realmId=|organizationId=|realmOnly=|search=/));
});

it("prefills every association name from the chosen connection even beyond the first organization page", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 const sharedOrg = { ...org, id: "shared-org-id", name: "Faraway organization", alias: "faraway" };
 fetcher.mockImplementation(async url => {
  if (url.includes("/workspace/connections?")) return json({ items: [{ connection, realm, organizations: [org, sharedOrg], organizationsEnabled: true }], total: 1, first: 0, max: 20 });
  if (url.includes("/targets/native-one?")) return json(connection);
  if (url.includes("/organizations?")) return json([{ id: org.id, name: org.name, alias: org.alias, domains: [] }]);
  return original(url);
 });
 await userEvent.click(screen.getByRole("button", { name: "Connections" }));
 await userEvent.click(await screen.findByRole("button", { name: "Create update link" }));
 const modal = await screen.findByRole("dialog");
 await waitFor(() => expect(within(modal).getByRole("combobox", { name: "Existing connection" })).toHaveValue("native-one"));
 expect(modal).toHaveTextContent("Faraway organization");
 expect(modal).toHaveTextContent("This update affects all 2 linked organizations.");
});

it("keeps Connections on the first page after a realm filter round trip while retaining search", async () => {
 const { fetcher } = setup();
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Connections" }));
 await screen.findByRole("grid", { name: "Existing SSO connections" });
 fireEvent.change(screen.getByRole("textbox", { name: "Search connections" }), { target: { value: "Company" } });
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("search=Company"));
 await user.click(screen.getByRole("button", { name: "Next connections page" }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("first=20"));
 await user.click(screen.getByRole("combobox", { name: "Realm" }));
 await user.click(await screen.findByRole("option", { name: /Customer realm/ }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("realmId=realm-full-id"));
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)?.[0]).toContain("first=0");
 const before = fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).length;
 await user.click(screen.getByRole("button", { name: "Clear realm" }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).length).toBeGreaterThan(before));
 const last = fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).at(-1)![0];
 expect(last).not.toContain("realmId=");
 expect(last).toContain("first=0");
 expect(last).toContain("search=Company");
 expect(screen.getByRole("textbox", { name: "Search connections" })).toHaveValue("Company");
 expect(screen.getByRole("button", { name: "Previous connections page" })).toBeDisabled();
});

it("adds organizations through the selected row's native realm and refreshes the flat catalogue", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async (url, init) => {
  if (url.endsWith("/connections/native-two/organizations") && init?.method === "POST") return json(connection);
  if (url.includes("/organizations?") && !url.includes("/workspace/")) return json([{ id: "additional-org", name: "Additional", alias: "additional", domains: [] }]);
  return original(url);
 });
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Connections" }));
 const grid = await screen.findByRole("grid", { name: "Existing SSO connections" });
 const before = fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).length;
 const row = within(grid).getByText("Other realm").closest("tr")!;
 await user.click(within(row).getByRole("button", { name: "Add organizations" }));
 await user.click(await screen.findByRole("checkbox", { name: "Additional" }));
 await user.click(screen.getByRole("button", { name: "Add selected organizations" }));
 await screen.findByText("Organizations added.");
 const write = fetcher.mock.calls.find(([url, init]) => url.endsWith("/connections/native-two/organizations") && init?.method === "POST")!;
 expect(write[0]).toBe("https://sso.test/admin/realms/other/idp-setup-links/connections/native-two/organizations");
 expect(JSON.parse(String(write[1]?.body))).toEqual({ organizationIds: ["additional-org"] });
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/connections?")).length).toBe(before + 1);
 expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("disables provisioning only through the selected realm's authorized API", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 let provisioningState: string | null = "ACTIVE";
 const disableUrl = "https://sso.test/admin/realms/customer/idp-setup-links/connections/native-one/provisioning/disable";
 fetcher.mockImplementation(async (url, init) => {
  if (url.includes("/workspace/connections?")) return json({
   items: [
    { connection: { ...connection, organizationIds: [org.id], shared: false, provisioningState }, realm, organizations: [org], organizationsEnabled: true },
    { connection: { ...connection, id: "native-two", organizationIds: [], shared: false, provisioningState: "ACTIVE" }, realm: other, organizations: [], organizationsEnabled: true },
   ], total: 2, first: 0, max: 20,
  });
  if (url.endsWith("/idp-setup-links/access")) return json({
   platformOwner: true, realmWideAllowed: true, organizationsEnabled: true, provisioningAvailable: url.includes("/realms/customer/"),
  });
  if (url === disableUrl && init?.method === "POST") {
   provisioningState = null;
   return new Response(null, { status: 204 });
  }
  return original(url);
 });
 const user = userEvent.setup();
 await user.click(screen.getByRole("button", { name: "Connections" }));
 const grid = await screen.findByRole("grid", { name: "Existing SSO connections" });
 expect(within(grid).queryByRole("button", { name: "Disable provisioning" })).not.toBeInTheDocument();
 await user.click(screen.getByRole("combobox", { name: "Realm" }));
 await user.click(await screen.findByRole("option", { name: /Customer realm/ }));
 await user.click(await screen.findByRole("button", { name: "Disable provisioning" }));
 const confirmation = await screen.findByRole("dialog", { name: "Disable provisioning?" });
 expect(confirmation).toHaveTextContent("Company SSO");
 expect(confirmation).toHaveTextContent("Acme");
 await user.click(within(confirmation).getByRole("button", { name: "Disable permanently" }));
 expect(await screen.findByText("Provisioning disabled.")).toBeVisible();
 await waitFor(() => expect(screen.queryByRole("button", { name: "Disable provisioning" })).not.toBeInTheDocument());
 expect(fetcher.mock.calls.filter(([url, init]) => url === disableUrl && init?.method === "POST")).toHaveLength(1);
});

it("hides unsupported row actions and retains a compact expandable association scope", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async url => url.includes("/workspace/connections?") ? json({ items: [{ connection: { ...connection, updateAllowed: false, linkOrganizationsAllowed: false }, realm, organizations: [org], organizationsEnabled: true }], total: 1, first: 0, max: 20 }) : original(url));
 await userEvent.click(screen.getByRole("button", { name: "Connections" }));
 const grid = await screen.findByRole("grid", { name: "Existing SSO connections" });
 expect(within(grid).queryByRole("button", { name: "Create update link" })).not.toBeInTheDocument();
 expect(within(grid).queryByRole("button", { name: "Add organizations" })).not.toBeInTheDocument();
 expect(within(grid).getByText("Manage in Keycloak")).toBeVisible();
 const summary = within(grid).getByText("2 organizations · Shared connection");
 expect(summary.closest("details")).not.toHaveAttribute("open");
 await userEvent.click(summary);
 expect(within(grid).getByText("shared-org-id")).toBeVisible();
 expect(within(grid).getByText("Acme")).toBeVisible();
});

it("withdraws pending provisioning from an activated link and keeps its SSO details open", async () => {
 const { fetcher } = setup(); const original = fetcher.getMockImplementation()!;
 let withdrawn = false;
 const linkUrl = `https://sso.test/admin/realms/customer/idp-setup-links/${link.id}`;
 fetcher.mockImplementation(async (url, init) => {
  if (url === linkUrl && init?.method === "DELETE") {
   withdrawn = true;
   return new Response(null, { status: 204 });
  }
  if (url.includes("/workspace/links?")) return json({ items: [{
   link: { ...link, purpose: "CREATE", status: "ACTIVATED", provisioningOffered: !withdrawn, provisioningWithdrawn: withdrawn },
   realm, organizations: [org],
  }], total: 1, first: 0, max: 20 });
  return original(url);
 });
 const user = userEvent.setup();
 await user.click(await screen.findByRole("button", { name: "View details" }));
 const details = screen.getByRole("complementary", { name: "Setup progress" });
 await user.click(within(details).getByRole("button", { name: "Withdraw provisioning" }));
 const dialog = screen.getByRole("dialog", { name: "Withdraw provisioning?" });
 expect(dialog).toHaveTextContent("Single sign-on stays active.");
 await user.click(within(dialog).getByRole("button", { name: "Withdraw provisioning" }));
 expect(await within(details).findByText("Provisioning offer withdrawn")).toBeVisible();
 expect(within(details).getByText("Activated")).toBeVisible();
 expect(within(details).queryByRole("button", { name: "Withdraw provisioning" })).not.toBeInTheDocument();
 expect(fetcher.mock.calls.filter(([url, init]) => url === linkUrl && init?.method === "DELETE")).toHaveLength(1);
});

it("does not expose instance management to a realm administrator with no realm filter", async () => {
 const { fetcher } = setup();
 const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async (url: string) => url.endsWith("/workspace/access") ? json({ instanceAdmin: false }) : original(url));
 await userEvent.click(screen.getByRole("button", { name: "Profiles" }));
 await screen.findByText("Choose a realm to manage its reusable setup profiles.");
 expect(screen.queryByRole("button", { name: "New profile" })).not.toBeInTheDocument();
 expect(fetcher.mock.calls.some(([url]) => url.includes("/workspace/profiles"))).toBe(false);
});

it("loads one global links page and opens progress only on demand", async () => {
 const { fetcher } = setup();
 const grid = await screen.findByRole("grid", { name: "Setup links" });
 expect(within(grid).getByText("Customer SSO")).toBeInTheDocument();
 expect(screen.queryByRole("complementary")).not.toBeInTheDocument();
 for (const name of ["Links", "Connections", "Activity", "Profiles", "Settings"]) expect(screen.getByRole("button", { name })).toBeInTheDocument();
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/links?")).length).toBe(1);
 expect(fetcher.mock.calls.some(([url]) => url.includes("briefRepresentation"))).toBe(false);
 await userEvent.click(within(grid).getByRole("button", { name: "View details" }));
 expect(await screen.findByRole("complementary", { name: "Setup progress" })).toHaveTextContent("realm-full-id");
 expect(screen.getByRole("button", { name: "Copy organization ID" })).toBeInTheDocument();
 await userEvent.click(screen.getByRole("button", { name: "Close details" }));
 await userEvent.click(screen.getByRole("button", { name: "Next links page" }));
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("/workspace/links?") && url.includes("first=20"))).toBe(true));
});
it("searches and pages bounded directories, clearing incompatible organizations without leaving home", async () => {
 const { fetcher } = setup();
 await screen.findByRole("grid", { name: "Setup links" });
 await userEvent.click(screen.getByRole("combobox", { name: "Organization" }));
 await userEvent.click(await screen.findByRole("option", { name: /Acme/ }));
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("organizationId=org-full-id"))).toBe(true));
 fireEvent.focus(screen.getByRole("combobox", { name: "Realm" }));
 fireEvent.change(screen.getByRole("combobox", { name: "Realm" }), { target: { value: "other" } });
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("/realms?") && url.includes("search=other") && url.includes("max=20"))).toBe(true));
 await userEvent.click(screen.getByRole("button", { name: "Next realm results" }));
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("/realms?") && url.includes("first=20"))).toBe(true));
 await userEvent.click(screen.getByRole("option", { name: /Other realm/ }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/links?")).at(-1)?.[0]).toContain("realmId=other-realm-id"));
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/links?")).at(-1)?.[0]).not.toContain("organizationId=");
 expect(screen.getByRole("grid", { name: "Setup links" })).toBeInTheDocument();
});
it("shows audit actions, outcomes, full distinct scope IDs and old delivery correlation", async () => {
 setup();
 await userEvent.click(screen.getByRole("button", { name: "Activity" }));
 const grid = await screen.findByRole("grid", { name: "Setup activity" });
 expect(within(grid).getByText("Sign-in test failed")).toBeInTheDocument();
 expect(within(grid).getByText("Failed")).toBeInTheDocument();
 await userEvent.click(within(grid).getByRole("button", { name: "View event" }));
 const details = await screen.findByRole("complementary", { name: "Activity details" });
 for (const text of ["Customer realm", "realm-full-id", "Event organization", "Connection organizations", "Acme Europe", "shared-org-id", "SUBJECT_MISMATCH"]) expect(details).toHaveTextContent(text);
 await userEvent.click(within(details).getByText("Notification delivery"));
 expect(details).toHaveTextContent("No notification record is linked to this event.");
});
it("discards stale links and chooses a realm inside Create link", async () => {
 const { fetcher } = setup();
 await screen.findByRole("grid", { name: "Setup links" });
 let resolve!: (response: Response) => void;
 const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async (url) => url.includes("status=ALL") ? new Promise<Response>(yes => { resolve = yes; }) : original(url));
 fireEvent.change(screen.getByRole("combobox", { name: "Status" }), { target: { value: "ALL" } });
 await waitFor(() => expect(resolve).toBeDefined());
 fireEvent.change(screen.getByRole("combobox", { name: "Status" }), { target: { value: "OPEN" } });
 await act(async () => resolve(json({ items: [{ link: { ...link, targetIdentityProviderAlias: "Stale link" }, realm, organizations: [] }], total: 1, first: 0, max: 20 })));
 expect(screen.queryByText("Stale link")).not.toBeInTheDocument();
 await userEvent.click(screen.getByRole("button", { name: "Create link" }));
 const modal = await screen.findByRole("dialog");
 expect(within(modal).getByRole("combobox", { name: "Realm" })).toBeInTheDocument();
 expect(within(modal).queryByRole("button", { name: "Create" })).not.toBeInTheDocument();
 await userEvent.click(within(modal).getByRole("combobox", { name: "Realm" }));
 await userEvent.click(await screen.findByRole("option", { name: /Customer realm/ }));
 expect(await screen.findByRole("button", { name: "Create" })).toBeInTheDocument();
 expect(fetcher.mock.calls.some(([url]) => url === "https://sso.test/admin/realms/customer/idp-setup-links/access")).toBe(true);
 await userEvent.keyboard("{Escape}");
 expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
 expect(screen.getByRole("button", { name: "Create link" })).toHaveFocus();
});

it("renders an empty state without a scrollable grid and counts links by total", async () => {
 const { fetcher } = setup();
 expect(await screen.findByText("21 links")).toBeVisible();
 fetcher.mockResolvedValue(json({ items: [{ link, realm, organizations: [] }], total: 1, first: 0, max: 20 }));
 await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
 expect(await screen.findByText("1 link")).toBeVisible();
 fetcher.mockResolvedValue(json({ items: [], total: 0, first: 0, max: 20 }));
 await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
 expect(await screen.findByText("0 links")).toBeVisible();
 expect(screen.getByText("No matching setup links.")).toBeVisible();
 expect(screen.queryByRole("grid", { name: "Setup links" })).not.toBeInTheDocument();
});

it("hides a previous principal's links and ignores its in-flight responses", async () => {
 const { api, view, fetcher } = setup();
 await screen.findByRole("grid", { name: "Setup links" });
 let resolve!: (response: Response) => void;
 fetcher.mockImplementation(() => new Promise<Response>(yes => { resolve = yes; }));
 fireEvent.change(screen.getByRole("combobox", { name: "Status" }), { target: { value: "ALL" } });
 await waitFor(() => expect(resolve).toBeDefined());
 const secondKeycloak = { ...keycloak, subject: "other-owner" } as Keycloak;
 const secondApi = new WorkspaceApi("https://sso.test", "master", secondKeycloak);
 fetcher.mockResolvedValue(json({ items: [], total: 0, first: 0, max: 20 }));
 view.rerender(<FocusedWorkspace api={secondApi} keycloak={secondKeycloak} serverBaseUrl="https://sso.test" />);
 expect(screen.queryByText("Customer SSO")).not.toBeInTheDocument();
 await act(async () => resolve(json({ items: [{ link, realm, organizations: [org] }], total: 1, first: 0, max: 20 })));
 expect(screen.queryByText("Customer SSO")).not.toBeInTheDocument();
 expect(api).not.toBe(secondApi);
});
it("does not offer old directory choices while a new search is being debounced", async () => {
 setup();
 await screen.findByRole("grid", { name: "Setup links" });
 fireEvent.focus(screen.getByRole("combobox", { name: "Realm" }));
 await screen.findByRole("option", { name: /Customer realm/ });
 fireEvent.change(screen.getByRole("combobox", { name: "Realm" }), { target: { value: "different-name" } });
 expect(screen.queryByRole("option", { name: /Customer realm/ })).not.toBeInTheDocument();
});
it("copies full IDs and reports unavailable clipboard access safely", async () => {
 setup();
 await userEvent.click(await screen.findByRole("button", { name: "View details" }));
 const copy = vi.fn().mockResolvedValue(undefined);
 Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: copy } });
 await userEvent.click(screen.getByRole("button", { name: "Copy realm ID" }));
 expect(copy).toHaveBeenCalledWith("realm-full-id");
 Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
 fireEvent.click(screen.getByRole("button", { name: "Copy realm ID" }));
 expect(await screen.findByText("Could not copy")).toBeInTheDocument();
});
it("supports keyboard directory selection and dismisses results when focus leaves", async () => {
 setup();
 await screen.findByRole("grid", { name: "Setup links" });
 const input = screen.getByRole("combobox", { name: "Realm" });
 fireEvent.focus(input);
 const option = await screen.findByRole("option", { name: /Customer realm/ });
 fireEvent.keyDown(input, { key: "ArrowDown" });
 expect(option).toHaveFocus();
 await userEvent.click(screen.getByRole("combobox", { name: "Organization" }));
 expect(input).toHaveAttribute("aria-expanded", "false");
});

it("uses a clear not-started progress label for an unused active invitation", async () => {
 setup(); const grid = await screen.findByRole("grid", { name: "Setup links" });
 expect(within(grid).getByText("Not started")).toBeInTheDocument();
});
it("keeps the Keycloak realm name alongside its display name and full ID", async () => {
 setup(); await userEvent.click(await screen.findByRole("button", { name: "View details" }));
 const detail = await screen.findByRole("complementary", { name: "Setup progress" });
 expect(within(detail).getByText("customer", { exact: true })).toBeInTheDocument();
});
it("returns directory paging focus to the search field before a loading button becomes disabled", async () => {
 const { fetcher } = setup();
 await screen.findByRole("grid", { name: "Setup links" });
 const input = screen.getByRole("combobox", { name: "Realm" });
 await userEvent.click(input);
 await screen.findByRole("option", { name: /Other realm/ });
 const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(url => url.includes("/realms?") && url.includes("first=20") ? new Promise<Response>(() => {}) : original(url));
 await userEvent.click(screen.getByRole("button", { name: "Next realm results" }));
 expect(input).toHaveFocus();
 expect(input).toHaveAttribute("aria-expanded", "true");
});
it("shows failed open probes as Needs attention on home/details and filters with ATTENTION", async () => {
 const { fetcher } = setup({ status: "TEST_STARTED", lastError: "probe_subject_mismatch" });
 const grid = await screen.findByRole("grid", { name: "Setup links" });
 expect(within(grid).getByText("Needs attention")).toBeInTheDocument();
 expect(grid).not.toHaveTextContent("probe_subject_mismatch");
 await userEvent.click(within(grid).getByRole("button", { name: "View details" }));
 const detail = await screen.findByRole("complementary", { name: "Setup progress" });
 expect(within(detail).getByText("Needs attention")).toBeInTheDocument();
 fireEvent.change(screen.getByRole("combobox", { name: "Status" }), { target: { value: "ATTENTION" } });
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("/workspace/links?") && url.includes("status=ATTENTION"))).toBe(true));
});
it("refreshes links, selected progress and Activity while retaining realm/organization filters", async () => {
 const { fetcher } = setup();
 await screen.findByRole("grid", { name: "Setup links" });
 await userEvent.click(screen.getByRole("combobox", { name: "Organization" }));
 await userEvent.click(await screen.findByRole("option", { name: /Acme/ }));
 await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.includes("organizationId=org-full-id"))).toBe(true));
 await userEvent.click(await screen.findByRole("button", { name: "View details" }));
 await screen.findByRole("grid", { name: "Setup activity" });
 const original = fetcher.getMockImplementation()!;
 fetcher.mockImplementation(async url => {
   if (url.includes("/workspace/links?")) return json({ items: [{ link: { ...link, status: "TEST_SUCCEEDED" }, realm, organizations: [org] }], total: 1, first: 0, max: 20 });
   if (url.includes("/workspace/activity?")) return json({ items: [{ ...event, eventType: "TEST_SUCCEEDED", outcome: "SUCCESS" }], total: 1, first: 0, max: 20 });
   return original(url);
 });
 await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
 const progress = screen.getByRole("complementary", { name: "Setup progress" });
 await within(progress).findByText("Test succeeded");
 await within(progress).findByText("Sign-in test passed");
 expect(screen.getByRole("combobox", { name: "Realm" })).toHaveValue("Customer realm");
 expect(screen.getByRole("combobox", { name: "Organization" })).toHaveValue("Acme");
 expect(screen.getByRole("combobox", { name: "Status" })).toHaveValue("OPEN");
 await userEvent.click(screen.getByRole("button", { name: "Activity" }));
 await screen.findByRole("grid", { name: "Setup activity" });
 const before = fetcher.mock.calls.filter(([url]) => url.includes("/workspace/activity?")).length;
 await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
 await waitFor(() => expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/activity?")).length).toBe(before + 1));
 expect(fetcher.mock.calls.filter(([url]) => url.includes("/workspace/activity?")).at(-1)?.[0]).toContain("organizationId=org-full-id");
 expect(screen.getByRole("combobox", { name: "Organization" })).toHaveValue("Acme");
});
