/**
 * Runtime configuration for the admin panel.
 *
 * SetupAppResource injects a `window.__IDP_ADMIN_CONFIG__` object into the served shell with the server base
 * URL, the realm to authenticate against, the OIDC client id to log in with (security-admin-console), and
 * whether this is the multi-realm (master) panel. When that global is absent (e.g. running `vite dev`
 * standalone), the values fall back to the current URL and sensible defaults so the app can still be developed
 * against a running Keycloak.
 *
 * The panel decouples the *login* realm from the *target* realm (the realm whose setup links are being
 * managed), mirroring how Keycloak's own Admin Console lets a master admin manage every realm:
 *
 * - The panel served at `/realms/master/idp-setup/admin` authenticates against `master` and, because the
 *   master `security-admin-console` token carries the cross-realm `{realm}-realm` roles, can manage any realm.
 *   It runs in `multiRealm` mode and shows a realm switcher.
 * - The panel served at `/realms/{realm}/idp-setup/admin` authenticates against that realm and manages only
 *   links for organizations granted to a delegated user with `manage-idp-setup-links` plus organization FGAP.
 */
export type AdminEnvironment = {
  serverBaseUrl: string;
  /** Realm keycloak-js authenticates against — always the realm the panel is served from. */
  loginRealm: string;
  clientId: string;
  /** When true (the master panel), show a realm switcher and let the admin manage any realm. */
  multiRealm: boolean;
};

type InjectedEnvironment = Partial<AdminEnvironment>;

function readInjectedEnvironment(): InjectedEnvironment {
  const global = (
    window as unknown as { __IDP_ADMIN_CONFIG__?: InjectedEnvironment }
  ).__IDP_ADMIN_CONFIG__;
  return global && typeof global === "object" ? global : {};
}

/** Extracts the realm name from a path of the form `/realms/{realm}/idp-setup`. */
function realmFromPath(pathname: string): string | undefined {
  const match = /\/realms\/([^/]+)\/idp-setup/.exec(pathname);
  return match ? decodeURIComponent(match[1]) : undefined;
}

export function resolveEnvironment(): AdminEnvironment {
  const injected = readInjectedEnvironment();
  const url = new URL(window.location.href);

  const serverBaseUrl = (
    injected.serverBaseUrl ?? `${url.protocol}//${url.host}`
  ).replace(/\/+$/, "");
  const loginRealm = injected.loginRealm ?? realmFromPath(url.pathname) ?? "master";
  const clientId = injected.clientId ?? "security-admin-console";
  const multiRealm = injected.multiRealm ?? loginRealm === "master";

  return { serverBaseUrl, loginRealm, clientId, multiRealm };
}
