/** Runtime bootstrap injected by the independent SCIM owner shell. */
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
    window as unknown as { __SCIM_ADMIN_CONFIG__?: InjectedEnvironment }
  ).__SCIM_ADMIN_CONFIG__;
  return global && typeof global === "object" ? global : {};
}

/** Extracts the realm name from a path of the form `/realms/{realm}/scim-provisioning`. */
function realmFromPath(pathname: string): string | undefined {
  const match = /\/realms\/([^/]+)\/scim-provisioning/.exec(pathname);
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
