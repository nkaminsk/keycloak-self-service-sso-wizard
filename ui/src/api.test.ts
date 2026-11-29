import { afterEach, describe, expect, it, vi } from "vitest";

import {
  SetupApiError,
  IdpSetupClient,
  exchangeCapability,
  sessionFetch,
  type SetupSession,
} from "./api";
import type { SetupEnvironment } from "./config";

const environment: SetupEnvironment = {
  serverBaseUrl: "https://keycloak.example",
  apiBase: "https://keycloak.example/realms/customer/idp-setup",
  realm: "customer",
  locale: "en",
};

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });

it("aborts a stalled activity request and allows the next renewal to retry", async () => {
  vi.useFakeTimers();
  window.history.replaceState(null, "", "/?setup=link-a");
  let attempts = 0;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (url.endsWith("/bootstrap")) return json({ csrfToken: "csrf-a", expiresAt: 1234, contextId: "link-a" });
    if (!url.endsWith("/activity")) return json({ status: "ACTIVE" });
    expect(new Headers(init.headers).get("X-IDP-Setup-CSRF")).toBe("csrf-a");
    if (++attempts > 1) return new Response(null, { status: 204 });
    return new Promise<Response>((_resolve, reject) => {
      init.signal!.addEventListener("abort", () => reject(new DOMException("Timed out", "AbortError")));
    });
  });
  try {
    const client = new IdpSetupClient(environment);
    await client.getContext();
    const timeout = expect(client.keepAlive()).rejects.toMatchObject({ name: "AbortError" });
    await vi.advanceTimersByTimeAsync(10_000);
    await timeout;
    await client.keepAlive();
    expect(attempts).toBe(2);
  } finally {
    vi.useRealTimers(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/");
  }
});

describe("setup session API", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, "", "/");
  });

  it("keeps a nonsecret per-link context in the cleaned URL and binds requests to it", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup#ticket=abc_DEF-123");
    const calls: RequestInit[] = [];
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      calls.push(init ?? {});
      if (url.endsWith("/exchange")) return json({ csrfToken: "csrf-a", expiresAt: 1234, contextId: "link-a" });
      return json({ status: "ACTIVE" });
    });
    const client = new IdpSetupClient(environment);
    await client.getContext();
    expect(window.location.search).toBe("?setup=link-a");
    expect(window.location.hash).toBe("");
    expect(new Headers(calls[1].headers).get("X-IDP-Setup-Context")).toBe("link-a");
    window.history.replaceState(null, "", "/realms/customer/idp-setup?setup=link-b");
    await client.startTest();
    expect(new Headers(calls[1].headers).get("X-IDP-Setup-Context")).toBe("link-a");
  });

  it("recovers the selected link without adopting a different context", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup?setup=link-a");
    const calls: RequestInit[] = [];
    vi.stubGlobal("fetch", async (_url: string, init?: RequestInit) => {
      calls.push(init ?? {});
      return json({ csrfToken: "csrf-b", expiresAt: 1234, contextId: "link-b" });
    });
    await expect(new IdpSetupClient(environment).getContext()).rejects.toBeInstanceOf(SetupApiError);
    expect(new Headers(calls[0].headers).get("X-IDP-Setup-Context")).toBe("link-a");
    expect(calls).toHaveLength(1);
    expect(window.location.search).toBe("?setup=link-a");
  });

  it("rejects invalid or repeated context selectors before requesting recovery", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    for (const query of ["?setup=../admin", "?setup=a&setup=b", "?setup="]) {
      window.history.replaceState(null, "", `/realms/customer/idp-setup${query}`);
      await expect(new IdpSetupClient(environment).getContext()).rejects.toBeInstanceOf(SetupApiError);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("recovers a session after reload and uses recovered CSRF for mutations without exchanging a ticket", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup");
    const context = { status: "TEST_STARTED", draftCreated: true, draftProviderType: "oidc" };
    const requests: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      requests.push({ url, init });
      if (url.endsWith("/session/bootstrap")) return json({ csrfToken: "recovered-csrf", expiresAt: 1234 });
      if (url.endsWith("/session")) return json(context);
      if (url.endsWith("/session/test") && new Headers(init?.headers).get("X-IDP-Setup-CSRF") === "recovered-csrf") {
        return json({ status: "TEST_STARTED" });
      }
      return json({}, 404);
    });
    const client = new IdpSetupClient(environment);
    expect(await client.getContext()).toEqual(context);
    expect(await client.startTest()).toEqual({ status: "TEST_STARTED" });
    expect(requests.some(({ url }) => url.endsWith("/exchange"))).toBe(false);
    expect(requests[0].init?.credentials).toBe("same-origin");
    expect(new Headers(requests[0].init?.headers).get("X-IDP-Setup-Recover")).toBe("1");
  });

  it("uses the selected session and explicit credential intent for draft correction", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup?setup=link-a");
    const calls: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith("/session/bootstrap")) return json({ csrfToken: "csrf", expiresAt: 1234, contextId: "link-a" });
      return json({ draftRevision: 8, status: "DRAFT_CREATED", providerType: "oidc", configuration: {}, credentialPresent: { clientSecret: true, signingCertificate: false } });
    });
    const client = new IdpSetupClient(environment);
    await client.getDraft();
    await client.correctDraft(7, "KEEP", { providerType: "oidc", oidc: { clientId: "client", clientAuthMethod: "client_secret_post" } });
    const request = calls[2];
    expect(request.url.endsWith("/session/draft")).toBe(true);
    expect(request.init?.method).toBe("PUT");
    expect(new Headers(request.init?.headers).get("X-IDP-Setup-CSRF")).toBe("csrf");
    expect(new Headers(request.init?.headers).get("X-IDP-Setup-Context")).toBe("link-a");
    expect(JSON.parse(String(request.init?.body))).toEqual({ expectedDraftRevision: 7, credentialAction: "KEEP",
      draft: { providerType: "oidc", oidc: { clientId: "client", clientAuthMethod: "client_secret_post" } } });
  });

  it("has no provisioning or provider-specific directory client authority", () => {
    const client = new IdpSetupClient(environment);
    for (const name of ["listDomains", "challengeDomain", "verifyDomain", "publishDomain", "listDirectories", "getDirectory", "rotateDirectory", "setDirectoryActive", "syncDirectory", "listConnections", "createConnection", "setConnectionActive", "listCredentials", "issueCredential", "rotateCredential", "revokeCredential"]) {
      expect(client).not.toHaveProperty(name);
    }
  });

  it("rejects recovery without a valid cookie instead of exchanging a missing capability", async () => {
    window.history.replaceState(null, "", "/realms/customer/idp-setup");
    vi.stubGlobal("fetch", async () => json({ error: "invalid_setup_session" }, 404));
    await expect(new IdpSetupClient(environment).getContext()).rejects.toMatchObject({ status: 404, code: "invalid_setup_session" });
  });

  it("exchanges and removes the fragment capability without browser storage", async () => {
    window.history.replaceState(
      null,
      "",
      "/realms/customer/idp-setup#ticket=abc_DEF-123",
    );
    const fetchMock = vi
      .fn()
      .mockResolvedValue(json({ csrfToken: "csrf", expiresAt: 1234 }));
    vi.stubGlobal("fetch", fetchMock);
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");

    const session = await exchangeCapability(environment);

    expect(fetchMock).toHaveBeenCalledWith(
      `${environment.apiBase}/exchange`,
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        body: JSON.stringify({ ticket: "abc_DEF-123" }),
      }),
    );
    expect(session).toEqual({ csrfToken: "csrf", expiresAt: 1234 });
    expect(window.location.hash).toBe("");
    expect(storageSpy).not.toHaveBeenCalled();
  });

  it("rejects a non-base64url fragment before making a request", async () => {
    window.history.replaceState(
      null,
      "",
      "/realms/customer/idp-setup#ticket=not%20base64url",
    );
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(exchangeCapability(environment)).rejects.toBeInstanceOf(
      SetupApiError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
    expect(window.location.hash).toBe("");
  });

  it("sends the in-memory CSRF token on mutations", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    const session: SetupSession = { csrfToken: "csrf", expiresAt: 1234 };

    await sessionFetch(environment, session, "/cancel", { method: "POST" });

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${environment.apiBase}/session/cancel`);
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("X-IDP-Setup-CSRF")).toBe("csrf");
  });

  it("preserves the public error code and description so activation conflicts can be recovered", async () => {
    const error = await SetupApiError.fromResponse(json({
      error: "two_successful_tests_required",
      errorDescription: "Complete both sign-in tests again.",
      correlationId: "request-123",
    }, 409));
    expect(error).toMatchObject({ code: "two_successful_tests_required", message: "Complete both sign-in tests again.", status: 409, correlationId: "request-123" });
  });
});


it.each([
  ["too_many_requests", 429, /wait 60 seconds/i],
])("gives safe rate guidance for %s instead of a server body", async (code, status, expected) => {
  const error = await SetupApiError.fromResponse(json({ error: code, errorDescription: "unsafe-secret-body" }, status as number));
  expect(error.message).toMatch(expected as RegExp); expect(error.message).not.toContain("unsafe-secret-body");
});

it.each([
  ["12", 12],
  ["Fri, 01 Jan 2027 00:00:09 GMT", 9],
  ["Fri, 01 Jan 2027 00:00:00 GMT", 0],
  ["invalid", 60],
  ["-1", 60],
] as const)("uses Retry-After %s for rate-limit guidance", async (header, seconds) => {
  vi.spyOn(Date, "now").mockReturnValue(Date.UTC(2027, 0, 1));
  const error = await SetupApiError.fromResponse(new Response(null, { status: 429, headers: { "Retry-After": header } }));
  expect(error).toMatchObject({ retryAfterSeconds: seconds });
  expect(error.message).toContain(seconds === 0 ? "try again" : `${seconds} seconds`);
});

it("binds registration and metadata import to the selected session with CSRF only on import", async () => {
  window.history.replaceState(null, "", "/?setup=link-a");
  const requests: { path: string; init: RequestInit }[] = [];
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    requests.push({ path, init });
    if (path.endsWith("/bootstrap")) return json({ csrfToken: "csrf-a", expiresAt: 1234, contextId: "link-a" });
    if (path.endsWith("/registration/saml")) return json({ providerType: "saml", redirectUri: "https://login.example/callback", entityId: "urn:sp", temporaryTestCallback: false, metadataUrl: null });
    return json({ document: "<metadata/>" });
  });
  const client = new IdpSetupClient(environment);
  expect(await client.getRegistration("saml")).toMatchObject({ entityId: "urn:sp" });
  expect(await client.importMetadata("saml", "https://idp.example/metadata")).toEqual({ document: "<metadata/>" });
  expect(requests.slice(1).map(request => new Headers(request.init.headers).get("X-IDP-Setup-Context"))).toEqual(["link-a", "link-a"]);
  expect(new Headers(requests[1].init.headers).has("X-IDP-Setup-CSRF")).toBe(false);
  expect(new Headers(requests[2].init.headers).get("X-IDP-Setup-CSRF")).toBe("csrf-a");
  expect(JSON.parse(String(requests[2].init.body))).toEqual({ providerType: "saml", url: "https://idp.example/metadata" });
});
