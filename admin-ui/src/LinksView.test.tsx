import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApiError, type AdminApi } from "./api";
import { LinksView } from "./LinksView";
import type { PagedLinks, SetupLink, SetupStatus } from "./types";

afterEach(cleanup);
const link = (status: SetupStatus, id = "link"): SetupLink => ({ id, status, allowedProviderTypes: ["oidc"], createdAt: 1800000000, expiresAt: 1800003600, createdByUsername: `issuer-${id}` });
const page = (status: SetupStatus): PagedLinks => ({ items: [link(status)], total: 1, first: 0, max: 50 });
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function show(listLinks: ReturnType<typeof vi.fn>, listOrganizations = vi.fn().mockResolvedValue([])) {
  const api = { listLinks, listOrganizations, listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }), getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }) } as unknown as AdminApi;
  render(<LinksView initialSection="links" api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  return api;
}

it.each(["success", "error"])("ignores a superseded refresh %s response", async (outcome) => {
  const old = deferred<PagedLinks>();
  const latest = deferred<PagedLinks>();
  show(vi.fn().mockResolvedValueOnce(page("ACTIVE")).mockReturnValueOnce(old.promise).mockReturnValueOnce(latest.promise));
  const user = userEvent.setup();
  await screen.findByRole("grid");
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await act(async () => latest.resolve(page("ACTIVATED")));
  expect(within(screen.getByRole("grid")).getByText("Activated")).toBeInTheDocument();
  await act(async () => outcome === "success" ? old.resolve(page("TEST_STARTED")) : old.reject(new AdminApiError("old authorization error", 403)));
  expect(within(screen.getByRole("grid")).getByText("Activated")).toBeInTheDocument();
  expect(screen.queryByText("You don't have permission to view setup links in this realm.")).not.toBeInTheDocument();
});

it("keeps the newer page when an older pagination response finishes last", async () => {
  const old = deferred<PagedLinks>();
  const first = { ...page("ACTIVE"), total: 101 };
  show(vi.fn().mockResolvedValueOnce(first).mockReturnValueOnce(old.promise).mockResolvedValueOnce({ ...page("ACTIVATED"), total: 101, first: 100 }));
  const user = userEvent.setup();
  await screen.findByRole("grid");
  await user.click(screen.getByRole("button", { name: "Go to next page" }));
  await user.click(screen.getByRole("button", { name: "Go to next page" }));
  await within(screen.getByRole("grid")).findByText("Activated");
  await act(async () => old.resolve({ ...page("TEST_STARTED"), total: 101, first: 50 }));
  expect(within(screen.getByRole("grid")).getByText("Activated")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  expect(screen.getByRole("status")).toHaveTextContent("101 setup links found");
});

it("refreshes an open detail drawer and closes it when the selected record disappears", async () => {
  show(vi.fn().mockResolvedValueOnce(page("ACTIVE")).mockResolvedValueOnce(page("ACTIVATED")).mockResolvedValueOnce({ items: [], total: 0, first: 0, max: 50 }));
  const user = userEvent.setup();
  await user.click(await screen.findByText("issuer-link"));
  expect(screen.getByText("Setup link details")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  expect(screen.queryAllByText("Active", { selector: "span.pf-v5-c-label__text" })).toHaveLength(0);
  expect(screen.getAllByText("Activated", { selector: "span.pf-v5-c-label__text" })).toHaveLength(2);
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  expect(screen.queryByText("Setup link details")).not.toBeInTheDocument();
});

it("offers withdrawal through the realm link details and preserves SSO progress", async () => {
  let withdrawn = false;
  const record = { ...link("ACTIVATED"), purpose: "CREATE", expiresAt: 2800003600 };
  const listLinks = vi.fn(async () => ({
    ...page("ACTIVATED"), items: [{ ...record, provisioningOffered: !withdrawn, provisioningWithdrawn: withdrawn }],
  }));
  const api = show(listLinks);
  api.revokeLink = vi.fn(async () => { withdrawn = true; });
  const user = userEvent.setup();
  await user.click(await screen.findByText("issuer-link"));
  await user.click(screen.getByRole("button", { name: "Withdraw provisioning" }));
  const dialog = screen.getByRole("dialog", { name: "Withdraw provisioning?" });
  await user.click(within(dialog).getByRole("button", { name: "Withdraw provisioning" }));
  expect(await screen.findByText("Provisioning offer withdrawn")).toBeVisible();
  expect(screen.getByText("Setup link details")).toBeVisible();
  expect(api.revokeLink).toHaveBeenCalledExactlyOnceWith("link");
});

it("filters on the server before pagination and uses the matching total", async () => {
  const records = [...Array.from({ length: 100 }, (_, i) => link("ACTIVE", String(i))), link("FAILED", "failed")];
  const listLinks = vi.fn(async (first: number, max: number, status?: SetupStatus) => {
    const matching = status ? records.filter(item => item.status === status) : records;
    return { items: matching.slice(first, first + max), total: matching.length, first, max };
  });
  show(listLinks);
  const user = userEvent.setup();
  await screen.findByRole("grid");
  await user.click(screen.getByRole("button", { name: "Go to next page" }));
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter by status" }), "FAILED");
  expect(await screen.findByText("issuer-failed")).toBeInTheDocument();
  expect(within(screen.getByRole("grid")).getAllByRole("row")).toHaveLength(2);
  expect(screen.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
  expect(screen.getByRole("status")).toHaveTextContent("1 setup link found");
});

it("includes in-progress links in Active and preserves the exact Not started status filter", async () => {
  const records = [link("ACTIVE", "unused"), link("DRAFT_CREATED", "draft"), link("FAILED", "failed")];
  const listLinks = vi.fn(async (first: number, max: number, status?: SetupStatus, filters?: { activeOnly?: boolean; organizationId?: string }) => {
    const items = status === "ACTIVE" ? [records[0]] : filters?.activeOnly ? records.slice(0, 2) : records;
    return { items, total: items.length, first, max };
  });
  const api = { listLinks, listOrganizations: vi.fn().mockResolvedValue([{ id: "org", name: "Acme", domains: [] }]), getAccess: vi.fn().mockResolvedValue({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: true }) } as unknown as AdminApi;
  render(<LinksView initialSection="links" initialStatus="OPEN" api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await screen.findByText("issuer-draft");
  expect(screen.queryByText("issuer-failed")).not.toBeInTheDocument();
  expect(listLinks).toHaveBeenLastCalledWith(0, 50, undefined, { activeOnly: true });
  expect(screen.getByRole("option", { name: "Active" })).toHaveValue("OPEN");
  const user = userEvent.setup();
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter links by organization" }), "org");
  await waitFor(() => expect(listLinks).toHaveBeenLastCalledWith(0, 50, undefined, { activeOnly: true, organizationId: "org" }));
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter by status" }), screen.getByRole("option", { name: "Not started" }));
  await waitFor(() => expect(screen.queryByText("issuer-draft")).not.toBeInTheDocument());
  expect(await screen.findByText("issuer-unused")).toBeInTheDocument();
  expect(listLinks).toHaveBeenLastCalledWith(0, 50, "ACTIVE", { organizationId: "org" });
  await user.selectOptions(screen.getByRole("combobox", { name: "Filter by status" }), "ALL");
  expect(await screen.findByText("issuer-failed")).toBeInTheDocument();
  expect(listLinks).toHaveBeenLastCalledWith(0, 50, undefined, { organizationId: "org" });
});

it("opens creation without loading a large directory and finds later organizations with server search", async () => {
  const organizations = Array.from({ length: 5000 }, (_, i) => ({ id: `org-${i}`, name: `Organization ${i}`, domains: [] }));
  const listOrganizations = vi.fn(async (first = 0, max = 100, search = "") => organizations.filter(org => org.name.includes(search)).slice(first, first + max));
  show(vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 50 }), listOrganizations);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Create setup link" }));
  expect(listOrganizations.mock.calls.every(([first, max]) => first === 0 && max === 20)).toBe(true);
  await user.type(screen.getByRole("textbox", { name: "Search available organizations" }), "Organization 4999");
  await user.click(await screen.findByRole("checkbox", { name: "Organization 4999" }));
  expect(screen.getByRole("checkbox", { name: "Organization 4999" })).toBeChecked();
  expect(listOrganizations).toHaveBeenLastCalledWith(0, 20, "Organization 4999");
});

it("opens from a later organization page with its name and association selected", async () => {
  const organizations = Array.from({ length: 21 }, (_, i) => ({ id: `org-${i}`, name: `Organization ${i}`, domains: [] }));
  const api = {
    getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }),
    listOrganizations: vi.fn(async (first = 0, max = 20, search = "", after?: string) => {
      const matches = organizations.filter(row => row.name.includes(search));
      const start = after ? matches.findIndex(row => row.id === after) + 1 : first;
      return matches.slice(start, start + max);
    }),
    listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await screen.findByRole("button", { name: "View connections for Organization 0" });
  await user.click(screen.getByRole("button", { name: "Next organizations" }));
  await user.click(await screen.findByRole("button", { name: "View connections for Organization 20" }));
  await user.click(screen.getByRole("button", { name: "Create setup link" }));
  expect(screen.getByRole("button", { name: "Remove Organization 20" })).toBeVisible();
  await screen.findByRole("checkbox", { name: "Organization 0" });
  expect(api.listOrganizations).toHaveBeenCalledTimes(3);
  expect(vi.mocked(api.listOrganizations).mock.calls.every(([first, max]) => first! <= 20 && max === 20)).toBe(true);
});


it.each([true, false])("shows realm settings navigation only for a platform owner (%s)", async platformOwner => {
  const api = { listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }), listOrganizations: vi.fn().mockResolvedValue([]), listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }), listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), getAccess: vi.fn().mockResolvedValue({ platformOwner, realmWideAllowed: platformOwner, organizationsEnabled: true }) } as unknown as AdminApi;
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await screen.findByRole("button", { name: "Create setup link" });
  expect(!!screen.queryByRole("button", { name: "Profiles & settings" })).toBe(platformOwner);
  if (platformOwner) await userEvent.setup().click(screen.getByRole("button", { name: "Profiles & settings" }));
  expect(!!screen.queryByRole("button", { name: "Realm settings" })).toBe(platformOwner);
  expect(!!screen.queryByRole("button", { name: "Notification history" })).toBe(platformOwner);
});

it("opens notification history for a realm owner when Organizations is disabled", async () => {
  const api = {
    listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }),
    listOrganizations: vi.fn().mockResolvedValue([]),
    listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }),
    listProfiles: vi.fn().mockResolvedValue([]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getAccess: vi.fn().mockResolvedValue({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: false }),
    outboxStatus: vi.fn().mockResolvedValue({ pending: 0, retrying: 0, leased: 0, delivered: 0, failed: 0, expired: 0, oldestOutstandingAt: null, oldestOutstandingAgeSeconds: 0, enabledDestinations: 0, totalDestinations: 0, policy: { historyDays: 30, expiryDays: 7, enabledTargetLimit: 5, totalTargetLimit: 5, workers: 1, cleanupBatch: 20, maxAttemptsPerRun: 5, runBudgetSeconds: 30, cleanupIntervalSeconds: 60, dispatchIntervalSeconds: 60 } }),
    listIntegrationEvents: vi.fn().mockResolvedValue([]),
    listDeliveries: vi.fn().mockResolvedValue([]),
  } as unknown as AdminApi;
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  await userEvent.setup().click(await screen.findByRole("button", { name: "Profiles & settings" }));
  await userEvent.setup().click(screen.getByRole("button", { name: "Notification history" }));
  expect(await screen.findByRole("region", { name: "Notification history" })).toBeInTheDocument();
  expect(screen.queryByRole("combobox", { name: "Notification history organization" })).not.toBeInTheDocument();
  expect(api.listOrganizations).not.toHaveBeenCalled();
});

it("offers a visible return to all setup links only when aggregate browsing is available", async () => {
  const api = { getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }), listOrganizations: vi.fn().mockResolvedValue([]), listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }) } as unknown as AdminApi;
  const onBack = vi.fn();
  const view = render(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" onBack={onBack} />);
  const back = screen.getByRole("button", { name: "All realms" });
  expect(back).toBeVisible();
  await userEvent.setup().click(back);
  expect(onBack).toHaveBeenCalledOnce();
  view.rerender(<LinksView api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  expect(screen.queryByRole("button", { name: "All realms" })).not.toBeInTheDocument();
});

it("revalidates a routed active link on its original page before opening its details", async () => {
  const later = { ...link("DRAFT_CREATED", "later"), targetIdentityProviderAlias: "Later connection", setupUrl: "https://invite.test/secret-token" };
  const api = { listLinks: vi.fn().mockResolvedValue({ items: [later], first: 20, max: 20, total: 21 }), listOrganizations: vi.fn().mockResolvedValue([]), getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }) } as unknown as AdminApi;
  render(<LinksView initialSection="links" initialStatus="OPEN" initialLink={{ id: "later", first: 20, max: 20 }} api={api} realm="customer" serverBaseUrl="https://keycloak.test" />);
  expect(await screen.findByText("Setup link details")).toBeInTheDocument();
  expect(api.listLinks).toHaveBeenCalledWith(20, 20, undefined, { activeOnly: true });
  expect(screen.getByRole("combobox", { name: "Filter by status" })).toHaveValue("OPEN");
  expect(screen.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  expect(document.body).not.toHaveTextContent("secret-token");
});

it("resets routed pagination and selection when its API context changes in the same realm", async () => {
  const old = { listLinks: vi.fn().mockResolvedValue({ items: [link("ACTIVE", "later")], first: 20, max: 20, total: 21 }), listOrganizations: vi.fn().mockResolvedValue([]), getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }) } as unknown as AdminApi;
  const next = { listLinks: vi.fn().mockResolvedValue({ items: [link("ACTIVE", "later")], first: 0, max: 20, total: 1 }), listOrganizations: vi.fn().mockResolvedValue([]), getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }) } as unknown as AdminApi;
  const view = render(<LinksView initialSection="links" initialStatus="OPEN" initialLink={{ id: "later", first: 20, max: 20 }} api={old} realm="customer" serverBaseUrl="https://old.test" />);
  await screen.findByText("Setup link details");
  view.rerender(<LinksView initialSection="links" api={next} realm="customer" serverBaseUrl="https://next.test" />);
  await screen.findByRole("grid");
  expect(next.listLinks).toHaveBeenLastCalledWith(0, 20, undefined, { activeOnly: true });
  expect(screen.queryByText("Setup link details")).not.toBeInTheDocument();
});


it("discards owner access and settings navigation when the realm changes", async () => {
  const oldAccess = deferred<{ platformOwner: boolean; realmWideAllowed: boolean; organizationsEnabled: boolean }>();
  const oldApi = { listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }), listOrganizations: vi.fn().mockResolvedValue([]), listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }), getAccess: vi.fn().mockReturnValue(oldAccess.promise) } as unknown as AdminApi;
  const otherApi = { listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }), listOrganizations: vi.fn().mockResolvedValue([]), listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }), getAccess: vi.fn().mockResolvedValue({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: true }), getConfiguration: vi.fn() } as unknown as AdminApi;
  const view = render(<LinksView api={oldApi} realm="old-realm" serverBaseUrl="https://sso.example" />);
  view.rerender(<LinksView api={otherApi} realm="new-realm" serverBaseUrl="https://sso.example" />);
  await act(async () => oldAccess.resolve({ platformOwner: true, realmWideAllowed: true, organizationsEnabled: true }));
  await screen.findByRole("button", { name: "Create setup link" });
  expect(screen.queryByRole("button", { name: "Profiles & settings" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Realm settings" })).not.toBeInTheDocument();
  expect(otherApi.getConfiguration).not.toHaveBeenCalled();
});
it("fails closed when access discovery is unavailable", async () => {
  const api = { listLinks: vi.fn().mockResolvedValue({ items: [], total: 0 }), listOrganizations: vi.fn().mockResolvedValue([]), listConnections: vi.fn().mockResolvedValue({ items: [], total: 0, first: 0, max: 20 }), getAccess: vi.fn().mockRejectedValue(new AdminApiError("unsafe", 503)) } as unknown as AdminApi;
  render(<LinksView api={api} realm="customer" serverBaseUrl="https://sso.example" />);
  expect(await screen.findByRole("region", { name: "Organizations and connections" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Create setup link" })).not.toBeInTheDocument();
  expect(screen.queryByRole("dialog", { name: "Create setup link" })).not.toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "Realm (no organization)" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Setup links" })).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Profiles & settings" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Realm settings" })).not.toBeInTheDocument();
  expect(api.listConnections).not.toHaveBeenCalled();
});
