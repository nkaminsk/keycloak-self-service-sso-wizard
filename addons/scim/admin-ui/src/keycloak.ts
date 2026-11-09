import Keycloak from "keycloak-js";
import type { AdminEnvironment } from "./config";

/**
 * Creates and initializes a keycloak-js instance against the realm's built-in security-admin-console client.
 * `login-required` reuses the existing Admin Console SSO session when present (silent), or redirects to the
 * login page otherwise. The panel is served from the same origin as Keycloak, so the default redirect URI (the
 * current location) is the registered `/realms/{realm}/scim-provisioning/admin/*` pattern.
 */
export async function initKeycloak(env: AdminEnvironment): Promise<Keycloak> {
  const keycloak = new Keycloak({
    url: env.serverBaseUrl,
    realm: env.loginRealm,
    clientId: env.clientId,
  });
  await keycloak.init({
    onLoad: "login-required",
    pkceMethod: "S256",
    checkLoginIframe: false,
    responseMode: "query",
  });
  return keycloak;
}
