import { afterEach, expect, it, vi } from "vitest";
import type Keycloak from "keycloak-js";
import { AdminApi, AdminApiError, safeAdminError } from "./api";
afterEach(() => vi.unstubAllGlobals());
it("refreshes native bearer authentication and uses only independent scoped endpoints", async () => {
 const fetcher = vi.fn().mockImplementation(async () => new Response("[]", { status: 200 })); vi.stubGlobal("fetch", fetcher);
 const updateToken = vi.fn().mockResolvedValue(false);
 const api = new AdminApi("https://host/auth", "customer", { token: "native-token", updateToken } as unknown as Keycloak);
 await api.listOrganizations(); await api.listProviders("org/id"); await api.listConnections("org/id");
 expect(updateToken).toHaveBeenCalledWith(30);
 expect(fetcher.mock.calls.map(call => call[0])).toEqual([
  "https://host/auth/admin/realms/customer/scim-provisioning/organizations?first=0&max=100",
  "https://host/auth/admin/realms/customer/scim-provisioning/organizations/org%2Fid/providers?first=0&max=100",
  "https://host/auth/admin/realms/customer/scim-provisioning/organizations/org%2Fid/connections?first=0&max=100",
 ]);
 expect(fetcher.mock.calls[0][1].headers.Authorization).toBe("Bearer native-token");
});
it("addresses realm-wide connections through the realm scope", async () => {
 const fetcher = vi.fn().mockImplementation(async () => new Response("[]", { status: 200 })); vi.stubGlobal("fetch", fetcher);
 const api = new AdminApi("https://host/auth", "customer", { token: "t", updateToken: vi.fn().mockResolvedValue(false) } as unknown as Keycloak);
 await api.listProviders(undefined); await api.listConnections(undefined); await api.listCredentials(undefined, "c/1");
 expect(fetcher.mock.calls.map(call => call[0])).toEqual([
  "https://host/auth/admin/realms/customer/scim-provisioning/realm/providers?first=0&max=100",
  "https://host/auth/admin/realms/customer/scim-provisioning/realm/connections?first=0&max=100",
  "https://host/auth/admin/realms/customer/scim-provisioning/realm/connections/c%2F1/credentials",
 ]);
});
it("never exposes untrusted response details as owner guidance", () => {
 expect(safeAdminError(new AdminApiError("stolen-secret", 403), "Request failed")).toBe("You do not have permission for this action.");
 expect(safeAdminError(new AdminApiError("stolen-secret", 409, undefined, "provisioning_total_credential_limit"), "Request failed")).toMatch(/existing credential remains valid/i);
});
