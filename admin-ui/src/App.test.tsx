import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "./App";
import type { AdminEnvironment } from "./config";
vi.mock("./keycloak", () => ({ initKeycloak: vi.fn().mockResolvedValue({ subject: "owner", token: "token", updateToken: vi.fn().mockResolvedValue(false) }) }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete (window as Window & { __IDP_ADMIN_CONFIG__?: Partial<AdminEnvironment> }).__IDP_ADMIN_CONFIG__; });
function configure(multiRealm: boolean, denied = false) {
 (window as Window & { __IDP_ADMIN_CONFIG__?: Partial<AdminEnvironment> }).__IDP_ADMIN_CONFIG__ = { serverBaseUrl: "https://sso.test", loginRealm: multiRealm ? "master" : "customer", multiRealm };
 vi.stubGlobal("fetch", vi.fn(async (url: string) => {
  if (denied && url.includes("/workspace/")) return new Response("{}", { status: 403 });
  if (url.endsWith("/access")) return new Response(JSON.stringify({ platformOwner: !denied, realmWideAllowed: !denied, organizationsEnabled: true }));
  if (url.includes("/workspace/links?")) {
   const realms = multiRealm ? ["customer", "partner"] : ["customer"];
   const items = realms.map(realm => ({
    link: { id: `${realm}-link`, status: "ACTIVE", targetIdentityProviderAlias: "Customer SSO", allowedProviderTypes: ["oidc"], createdAt: 1800000000, expiresAt: 2800003600 },
    realm: { id: `${realm}-id`, name: realm }, organizations: [],
   }));
   return new Response(JSON.stringify({ items, total: items.length, first: 0, max: 20 }));
  }
  if (url.includes("/workspace/")) return new Response(JSON.stringify({ items: [], total: 0, first: 0, max: 20 }));
  if (url.includes("/organizations?")) return new Response("[]");
  return new Response(JSON.stringify({ items: [], total: 0, first: 0, max: 20 }));
 }));
}
it.each([true, false])("opens a links-first workspace for multiRealm=%s without realm fanout", async multiRealm => {
 configure(multiRealm); render(<App />);
 const grid = await screen.findByRole("grid", { name: "Setup links" });
 expect(within(grid).getAllByText("Customer SSO")).toHaveLength(multiRealm ? 2 : 1);
 expect(screen.getByRole("button", { name: "Activity" })).toBeInTheDocument();
 expect(screen.getByRole("button", { name: "Create link" })).toBeEnabled();
 expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).includes("briefRepresentation"))).toBe(false);
 const realm = multiRealm ? "partner" : "customer";
 const row = within(grid).getByRole("row", { name: new RegExp(realm) });
 await userEvent.click(within(row).getByRole("button", { name: "View details" }));
 expect(await screen.findByRole("complementary", { name: "Setup progress" })).toHaveTextContent(`${realm}-id`);
 await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([url]) => {
  const { pathname, searchParams } = new URL(String(url));
  return pathname.endsWith("/workspace/activity") && searchParams.get("realmId") === `${realm}-id` && searchParams.get("setupLinkId") === `${realm}-link`;
 })).toBe(true));
 expect(screen.getByRole("grid", { name: "Setup links" })).toBeInTheDocument();
});
it("opens delegated administration without requesting the workspace for a non-owner", async () => {
 configure(false, true); render(<App />);
 await waitFor(() => expect(screen.getByRole("button", { name: "Organizations & connections" })).toBeInTheDocument());
 expect(await screen.findByRole("button", { name: "Create setup link" })).toBeEnabled();
 expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).includes("/admin/realms/customer/idp-setup-links?"))).toBe(true);
 expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).includes("/workspace/"))).toBe(false);
});
it("falls back to the login realm's active links after a forbidden workspace response", async () => {
 configure(true, true); render(<App />);
 expect(await screen.findByRole("button", { name: "Create setup link" })).toBeEnabled();
 expect(screen.getByRole("combobox", { name: "Filter by status" })).toHaveValue("OPEN");
 expect(screen.getByRole("banner")).toHaveTextContent("Realm: master");
 const urls = vi.mocked(fetch).mock.calls.map(([url]) => new URL(String(url)));
 expect(urls.some(url => url.pathname.endsWith("/workspace/links"))).toBe(true);
 expect(urls.some(url => url.pathname === "/admin/realms/master/idp-setup-links" && url.searchParams.get("activeOnly") === "true")).toBe(true);
});
it("keeps a multi-realm workspace independent of login-realm owner access", async () => {
 configure(true);
 const original = vi.mocked(fetch).getMockImplementation()!;
 vi.mocked(fetch).mockImplementation(async (...args) => String(args[0]).endsWith("/access")
   ? new Response(JSON.stringify({ platformOwner: false, realmWideAllowed: false, organizationsEnabled: false }))
   : original(...args));
 render(<App />);
 await screen.findByRole("grid", { name: "Setup links" });
 expect(screen.getByRole("button", { name: "Activity" })).toBeInTheDocument();
 expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).endsWith("/access"))).toBe(false);
});
