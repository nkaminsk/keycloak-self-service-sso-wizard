import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type Keycloak from "keycloak-js";
import { afterEach, expect, it, vi } from "vitest";
import { RealmList } from "./RealmList";
import type { SetupLink } from "./types";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const principal = (subject = "owner") => ({ subject, token: "access-token", updateToken: vi.fn().mockResolvedValue(false) }) as unknown as Keycloak;
const link = (id: string, extra: Partial<SetupLink> = {}): SetupLink => ({ id, status: "ACTIVE", allowedProviderTypes: ["oidc"], createdAt: 1800000000, expiresAt: 1800003600, ...extra });
const response = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
const realmResponse = (...names: string[]) => response(names.map(realm => ({ realm, enabled: true })));
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(yes => { resolve = yes; });
  return { promise, resolve };
}
function show(fetcher: (url: string) => Promise<Response>, keycloak = principal()) {
  vi.stubGlobal("fetch", vi.fn((url: string) => fetcher(url)));
  const onSelect = vi.fn(), onOpenLink = vi.fn();
  const view = render(<RealmList serverBaseUrl="https://sso.test" keycloak={keycloak} onSelect={onSelect} onOpenLink={onOpenLink} />);
  return { ...view, onSelect, onOpenLink, keycloak };
}

it("shows active setup links across realms with their scope before a realm is selected", async () => {
  const requests: string[] = [];
  show(async url => {
    requests.push(url);
    if (url.includes("briefRepresentation")) return realmResponse("beta", "alpha");
    return response({ items: [url.includes("/alpha/") ? link("shared", { organizationIds: ["org-a", "org-b"], purpose: "MAINTAIN", targetIdentityProviderAlias: "Acme SSO" }) : link("realm-link", { status: "DRAFT_CREATED", pendingIdentityProviderAlias: "in-progress" })], total: 1, first: 0, max: 20 });
  });
  const grid = await screen.findByRole("grid", { name: "Active setup links" });
  await within(grid).findByText("Acme SSO");
  expect(within(grid).getByText("alpha")).toBeInTheDocument();
  expect(within(grid).getByText("beta")).toBeInTheDocument();
  expect(within(grid).getByText("org-a, org-b")).toBeInTheDocument();
  expect(within(grid).getByText("Update connection")).toBeInTheDocument();
  expect(within(grid).getByText("Realm Connection (no orgs)")).toBeInTheDocument();
  expect(within(grid).getByText("Draft created")).toBeInTheDocument();
  expect(within(grid).getByText("Draft: in-progress")).toBeInTheDocument();
  expect(requests.filter(url => !url.includes("briefRepresentation")).every(url => url.endsWith("?first=0&max=20&activeOnly=true"))).toBe(true);
  expect(screen.getByRole("combobox", { name: "Filter by realm" })).toHaveValue("");
  expect(screen.queryByRole("button", { name: "Create setup link" })).not.toBeInTheDocument();
});

it("loads another link page only on request and routes its detail to the correct realm and page", async () => {
  const requests: string[] = [];
  const view = show(async url => {
    requests.push(url);
    if (url.includes("briefRepresentation")) return realmResponse("customer");
    const first = Number(new URL(url).searchParams.get("first"));
    return response({ items: first ? [link("later", { targetIdentityProviderAlias: "Later connection" })] : Array.from({ length: 20 }, (_, i) => link(`first-${i}`)), total: 21, first, max: 20 });
  });
  await screen.findByRole("button", { name: "Load more active links" });
  expect(requests).toHaveLength(2);
  expect(screen.getByRole("status")).toHaveTextContent("Showing 20 active setup links. More links are available.");
  await userEvent.setup().click(screen.getByRole("button", { name: "Load more active links" }));
  const row = (await screen.findByText("Later connection")).closest("tr")!;
  await userEvent.setup().click(within(row).getByRole("button", { name: "View details" }));
  expect(view.onOpenLink).toHaveBeenCalledWith("customer", { id: "later", first: 20, max: 20 });
  expect(screen.getByRole("status")).toHaveTextContent("Showing 21 active setup links.");
  expect(screen.queryByRole("button", { name: "Load more active links" })).not.toBeInTheDocument();
});

it("excludes forbidden realms and reports other realm failures without claiming complete results", async () => {
  show(async url => {
    if (url.includes("briefRepresentation")) return realmResponse("allowed", "forbidden", "unavailable");
    if (url.includes("/forbidden/")) return response({ errorDescription: "secret authorization internals" }, 403);
    if (url.includes("/unavailable/")) return response({ errorDescription: "secret server internals" }, 503);
    return response({ items: [link("allowed")], total: 1, first: 0, max: 20 });
  });
  await screen.findByText("Could not load setup links for unavailable. Results are incomplete.");
  expect(screen.getByRole("status")).toHaveTextContent("Showing 1 active setup link. Results are incomplete.");
  expect(screen.queryByText(/secret/)).not.toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "forbidden" })).not.toBeInTheDocument();
  expect(screen.getByRole("option", { name: "allowed" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Refresh" })).toBeEnabled();
});

it("bounds realm requests while loading the first page for every accessible realm", async () => {
  const pending: (() => void)[] = [];
  let running = 0, maximum = 0;
  show(async url => {
    if (url.includes("briefRepresentation")) return realmResponse("a", "b", "c", "d", "e", "f", "g");
    running++;
    maximum = Math.max(maximum, running);
    await new Promise<void>(resolve => pending.push(() => { running--; resolve(); }));
    return response({ items: [link(new URL(url).pathname.split("/")[3])], total: 1, first: 0, max: 20 });
  });
  await waitFor(() => expect(pending).toHaveLength(3));
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(pending).toHaveLength(3));
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(pending).toHaveLength(1));
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Showing 7 active setup links."));
  expect(maximum).toBe(3);
});

it("keeps the realm request limit when refresh supersedes in-flight pages", async () => {
  const pending: (() => void)[] = [];
  let running = 0, maximum = 0, directoryCalls = 0;
  show(async url => {
    if (url.includes("briefRepresentation")) { directoryCalls++; return realmResponse("a", "b", "c", "d"); }
    running++;
    maximum = Math.max(maximum, running);
    await new Promise<void>(resolve => pending.push(() => { running--; resolve(); }));
    return response({ items: [link(new URL(url).pathname.split("/")[3])], total: 1, first: 0, max: 20 });
  });
  await waitFor(() => expect(pending).toHaveLength(3));
  await userEvent.setup().click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(directoryCalls).toBe(2));
  expect(pending).toHaveLength(3);
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(pending).toHaveLength(3));
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(pending).toHaveLength(1));
  await act(async () => pending.splice(0).forEach(resolve => resolve()));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Showing 4 active setup links."));
  expect(maximum).toBe(3);
});

it.each(["server", "principal"])("discards results from the previous %s context", async change => {
  const old = deferred<Response>();
  const keycloak = principal("old-user");
  let oldRequest = true;
  const view = show(async url => {
    if (url.includes("briefRepresentation")) return realmResponse("customer");
    if (oldRequest) { oldRequest = false; return old.promise; }
    return response({ items: [link("new", { targetIdentityProviderAlias: "Current connection" })], total: 1, first: 0, max: 20 });
  }, keycloak);
  await waitFor(() => expect(oldRequest).toBe(false));
  if (change === "principal") keycloak.subject = "new-user";
  view.rerender(<RealmList serverBaseUrl={change === "server" ? "https://next.test" : "https://sso.test"} keycloak={keycloak} onSelect={view.onSelect} onOpenLink={view.onOpenLink} />);
  await screen.findByText("Current connection");
  await act(async () => old.resolve(response({ items: [link("stale", { targetIdentityProviderAlias: "Stale connection" })], total: 1, first: 0, max: 20 })));
  expect(screen.queryByText("Stale connection")).not.toBeInTheDocument();
  expect(screen.getByText("Current connection")).toBeInTheDocument();
});

it("ignores an older refresh error after the replacement results arrive", async () => {
  const old = deferred<Response>();
  let calls = 0;
  show(async url => {
    if (url.includes("briefRepresentation")) return realmResponse("customer");
    calls++;
    if (calls === 2) return old.promise;
    return response({ items: [link(String(calls), { targetIdentityProviderAlias: calls === 1 ? "First" : "Latest" })], total: 1, first: 0, max: 20 });
  });
  await screen.findByText("First");
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await screen.findByText("Latest");
  await act(async () => old.resolve(response({}, 503)));
  expect(screen.queryByText(/Results are incomplete/)).not.toBeInTheDocument();
  expect(screen.getByText("Latest")).toBeInTheDocument();
});

it("uses the optional realm filter as the only transition into the scoped workspace", async () => {
  const view = show(async url => url.includes("briefRepresentation") ? realmResponse("customer") : response({ items: [], total: 0, first: 0, max: 20 }));
  await userEvent.setup().selectOptions(await screen.findByRole("combobox", { name: "Filter by realm" }), "customer");
  expect(view.onSelect).toHaveBeenCalledWith("customer");
});

it("keeps same-principal token refresh results and shows authorized shared organization names", async () => {
  const keycloak = principal();
  show(async url => {
    if (url.includes("briefRepresentation")) return realmResponse("customer");
    keycloak.token = "refreshed-access-token";
    return response({ items: [link("shared", { organizationIds: ["a", "b"], organizationDisplayName: "Acme, Beta", setupUrl: "https://invite.test/private-token" })], total: 1, first: 0, max: 20 });
  }, keycloak);
  expect(await screen.findByText("Acme, Beta")).toHaveAttribute("title", "a, b");
  expect(screen.queryByText("a, b")).not.toBeInTheDocument();
  expect(document.body).not.toHaveTextContent("private-token");
});
