import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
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
