import Keycloak from "keycloak-js";
import type { AdminEnvironment } from "./config";

/** Reuses Admin Console SSO; the current panel URL is registered on security-admin-console. */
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
