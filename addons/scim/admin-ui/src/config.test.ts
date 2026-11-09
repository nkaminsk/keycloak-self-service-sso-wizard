import { afterEach, expect, it } from "vitest";
import { resolveEnvironment } from "./config";
afterEach(() => { delete (window as unknown as Record<string, unknown>).__SCIM_ADMIN_CONFIG__; });
it("reads its own native admin bootstrap without the SSO bootstrap", () => {
 (window as unknown as Record<string, unknown>).__SCIM_ADMIN_CONFIG__ = { serverBaseUrl: "https://host/auth", loginRealm: "customer", clientId: "security-admin-console", multiRealm: false };
 expect(resolveEnvironment()).toEqual({ serverBaseUrl: "https://host/auth", loginRealm: "customer", clientId: "security-admin-console", multiRealm: false });
});
