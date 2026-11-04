/**
 * Runtime configuration for the public setup wizard.
 *
 * The server injects only non-secret routing information. The one-time capability is read from the URL
 * fragment, which browsers do not send to Keycloak, reverse proxies, or access logs.
 */
export type SetupEnvironment = {
  serverBaseUrl: string;
  apiBase: string;
  realm: string;
  locale: string;
};

type InjectedEnvironment = Partial<{
  serverBaseUrl: string;
  realm: string;
  locale: string;
}>;

function readInjectedEnvironment(): InjectedEnvironment {
  // The extension's SetupAppResource injects a global config object into the served shell.
  const global = (
    window as unknown as { __IDP_SETUP_CONFIG__?: InjectedEnvironment }
  ).__IDP_SETUP_CONFIG__;
  if (global && typeof global === "object") {
    return global;
  }
  return {};
}

/**
 * Extracts the realm name from a path of the form `/realms/{realm}/idp-setup[/...]`.
 */
function realmFromPath(pathname: string): string | undefined {
  const match = /\/realms\/([^/]+)\/idp-setup/.exec(pathname);
  return match ? decodeURIComponent(match[1]) : undefined;
}

export function resolveEnvironment(): SetupEnvironment {
  const injected = readInjectedEnvironment();
  const url = new URL(window.location.href);

  const realm = injected.realm ?? realmFromPath(url.pathname) ?? "";
  const serverBaseUrl =
    injected.serverBaseUrl ?? `${url.protocol}//${url.host}`;
  const normalizedServerBaseUrl = serverBaseUrl.replace(/\/+$/, "");

  return {
    serverBaseUrl: normalizedServerBaseUrl,
    apiBase: `${normalizedServerBaseUrl}/realms/${encodeURIComponent(realm)}/idp-setup`,
    realm,
    locale: injected.locale ?? "en",
  };
}
