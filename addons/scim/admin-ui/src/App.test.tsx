import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
vi.mock("./keycloak", () => ({ initKeycloak: vi.fn().mockResolvedValue({ token: "native-admin", updateToken: async () => false }) }));
beforeEach(() => { (window as unknown as Record<string, unknown>).__SCIM_ADMIN_CONFIG__ = { serverBaseUrl: "https://host/auth", loginRealm: "customer", clientId: "security-admin-console", multiRealm: false }; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete (window as unknown as Record<string, unknown>).__SCIM_ADMIN_CONFIG__; });
it("offers realm-wide connections when native Organizations are off", async () => {
 const fetcher = vi.fn().mockImplementation(async (url: string) => new Response(JSON.stringify(url.endsWith("/access") ? { organizationsAvailable: false } : []), { status: 200 })); vi.stubGlobal("fetch", fetcher);
 render(<App />); expect(await screen.findByText(/Enable native Organizations/)).toBeInTheDocument();
 expect(await screen.findByRole("region", { name: "SCIM provisioning" })).toBeInTheDocument();
 expect(screen.getByRole("heading", { name: "Realm-wide provisioning connections" })).toBeInTheDocument();
 expect(fetcher.mock.calls.every(call => call[0].includes("/scim-provisioning/"))).toBe(true);
 expect(fetcher.mock.calls.some(call => call[0].includes("/scim-provisioning/realm/connections"))).toBe(true);
});
it("opens an enabled native organization and the independent owner workspace", async () => {
 vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: string) => new Response(JSON.stringify(url.endsWith("/access") ? { organizationsAvailable: true } : url.includes("/organizations?") ? [{ id: "acme", name: "Acme" }] : []), { status: 200 })));
 render(<App />); expect(await screen.findByRole("combobox", { name: "Connections for" })).toHaveDisplayValue("Acme");
 expect(screen.getByRole("option", { name: "Realm-wide connections" })).toBeInTheDocument();
 expect(await screen.findByRole("region", { name: "SCIM provisioning" })).toBeInTheDocument();
 expect(screen.queryByText(/setup links|setup profiles/i)).not.toBeInTheDocument();
});
it("keeps denied native authority separate from untrusted server messages", async () => {
 vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => new Response(JSON.stringify({ error: "access_denied", errorDescription: "untrusted-secret" }), { status: 403 })));
 render(<App />); expect(await screen.findByText("You do not have permission for this action.")).toBeInTheDocument();
 expect(screen.queryByText("untrusted-secret")).not.toBeInTheDocument();
});

it.each(["Issue credential", "Rotate"])("keeps realm and organization selected until %s delivers its one-time secret", async action => {
 const user = userEvent.setup();
 (window as unknown as Record<string, unknown>).__SCIM_ADMIN_CONFIG__ = { serverBaseUrl: "https://host/auth", loginRealm: "master", clientId: "security-admin-console", multiRealm: true };
 let deliver!: (response: Response) => void;
 const pending = new Promise<Response>(resolve => { deliver = resolve; });
 const credential = { id: "credential", expiresAt: 1800000000, revoked: false };
 const fetcher = vi.fn(async (url: string, init: RequestInit) => {
   if (init.method === "POST") return pending;
   const body = url.includes("/admin/realms?") ? [{ id: "master", realm: "master" }, { id: "tenant", realm: "tenant" }]
     : url.endsWith("/access") ? { organizationsAvailable: true }
     : url.includes("/organizations?") ? [{ id: "a", name: "Acme" }, { id: "b", name: "Beta" }]
     : url.includes("/organizations/a/connections?") ? [{ id: "directory", state: "ACTIVE", version: 1 }]
     : url.endsWith("/credentials") ? [credential] : [];
   return Response.json(body);
 });
 vi.stubGlobal("fetch", fetcher);
 render(<App />);
 await user.click(await screen.findByRole("button", { name: "Manage connection directory" }));
 const realm = screen.getByRole("combobox", { name: "Realm" });
 const scope = screen.getByRole("combobox", { name: "Connections for" });
 await user.click(await screen.findByRole("button", { name: action }));
 expect(realm).toBeDisabled();
 expect(scope).toBeDisabled();
 expect(screen.getByRole("button", { name: "Refresh organizations" })).toBeDisabled();
 await user.selectOptions(scope, "org:b"); await user.selectOptions(realm, "tenant");
 expect(realm).toHaveValue("master"); expect(scope).toHaveValue("org:a");
 await act(async () => deliver(Response.json({ ...credential, secret: "directory-secret" })));
 expect(await screen.findByText("directory-secret")).toBeVisible();
 expect(scope).toBeDisabled();
 await user.click(screen.getByRole("button", { name: "I have saved the secret" }));
 expect(scope).toBeEnabled(); expect(realm).toBeEnabled();
 await user.selectOptions(scope, "org:b");
 expect(screen.queryByText("directory-secret")).not.toBeInTheDocument();
});

it("loads one organization page and searches for a later scope while preserving the selection", async () => {
 const calls: URL[] = [];
 const user = userEvent.setup();
 vi.stubGlobal("fetch", vi.fn(async (url: string) => {
   const request = new URL(url);
   if (request.pathname.endsWith("/organizations")) {
     calls.push(request);
     const rows = request.searchParams.get("search") === "Later" ? [{ id: "later", name: "Later" }]
       : Array.from({ length: 20 }, (_, i) => ({ id: String(i), name: `Customer ${i}` }));
     return Response.json(rows);
   }
   return Response.json(url.endsWith("/access") ? { organizationsAvailable: true } : []);
 }));
 render(<App />);
 const scope = await screen.findByRole("combobox", { name: "Connections for" });
 expect(scope).toHaveValue("org:0");
 expect(calls).toHaveLength(1);
 await user.type(screen.getByRole("searchbox", { name: "Search organizations" }), "Later");
 await screen.findByRole("option", { name: "Later" });
 expect(scope).toHaveValue("org:0");
 await user.selectOptions(scope, "org:later");
 expect(scope).toHaveDisplayValue("Later");
 expect(calls.every(call => call.searchParams.get("max") === "20")).toBe(true);
});
