import { afterEach, describe, expect, it, vi } from "vitest";
import type Keycloak from "keycloak-js";

import { AdminApi, AdminApiError, safeAdminError } from "./api";

it("explains a required field that is unavailable in the invitation realm", () => {
  expect(safeAdminError(new AdminApiError("Required mapping field 'employeeId' must exist in Keycloak User Profile and be approved in this realm's settings.", 400, undefined, "required_mapping_unavailable"), "Could not create link."))
    .toBe('Required mapping field "employeeId" must exist in Keycloak User profile and be approved under realm Settings → Approved custom fields.');
});

const keycloak = {
  token: "token",
  updateToken: vi.fn().mockResolvedValue(false),
  login: vi.fn(),
} as unknown as Keycloak;

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });

describe("plugin administration API", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("continues disabling the same connection until the server reports completion", async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json({ state: "DISABLING", connectionId: "original" }, 202))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetcher);
    await new AdminApi("https://host", "tenant", keycloak).disableProvisioning("provider/id");
    const path = "https://host/admin/realms/tenant/idp-setup-links/connections/provider%2Fid/provisioning/disable";
    expect(fetcher.mock.calls.map(([url, init]) => [url, init.method])).toEqual([
      [path, "POST"], [path + "?provisioningConnectionId=original", "POST"]]);
  });

  it("pins the initial disable to the displayed directory and rejects an unexpected replacement", async () => {
    const fetcher = vi.fn().mockResolvedValueOnce(json({ state: "DISABLING", connectionId: "replacement" }, 202));
    vi.stubGlobal("fetch", fetcher);
    await expect(new AdminApi("https://host", "tenant", keycloak).disableProvisioning("provider", "original")).rejects.toThrow();
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher.mock.calls[0][0]).toBe("https://host/admin/realms/tenant/idp-setup-links/connections/provider/provisioning/disable?provisioningConnectionId=original");
  });

  it("loads outbox health only for the encoded organization scope", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ pending: 2 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(new AdminApi("https://keycloak.example", "customer", keycloak).outboxStatus("org/a")).resolves.toMatchObject({ pending: 2 });
    expect(fetchMock.mock.calls[0][0]).toBe("https://keycloak.example/admin/realms/customer/idp-setup-links/organizations/org%2Fa/integrations/outbox");
  });

  it("defaults integration history to authenticated realm routes while preserving encoded organization filters", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => json([]));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await api.listIntegrationEvents(); await api.listDeliveries(); await api.outboxStatus();
    await api.listIntegrationEvents("org/a"); await api.listDeliveries("org/a");
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      "https://keycloak.example/admin/realms/customer/idp-setup-links/integrations/events?first=0&max=100",
      "https://keycloak.example/admin/realms/customer/idp-setup-links/integrations/deliveries?first=0&max=100",
      "https://keycloak.example/admin/realms/customer/idp-setup-links/integrations/outbox",
      "https://keycloak.example/admin/realms/customer/idp-setup-links/organizations/org%2Fa/integrations/events?first=0&max=100",
      "https://keycloak.example/admin/realms/customer/idp-setup-links/organizations/org%2Fa/integrations/deliveries?first=0&max=100",
    ]);
  });

  it("loads redacted targets from the extension endpoint", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json([]));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);

    await api.listRotationTargets("org-a");

    const [url] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain(
      "/admin/realms/customer/idp-setup-links/targets?organizationId=org-a",
    );
    expect(url).not.toContain("/identity-provider/instances");
  });

  it("resolves a selected target by immutable ID and encodes filtered catalogue cursors", async () => {
    const fetcher = vi.fn<(url: string) => Promise<Response>>(async () => json([])); vi.stubGlobal("fetch", fetcher);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await api.getTarget("provider/a", "org/a");
    await api.listRotationTargets("org/a", 0, 20, "North & East", "last/id");
    await api.listProfiles("org/a", false, 0, 20, "North & East", "last/id");
    expect(new URL(fetcher.mock.calls[0][0]).pathname).toMatch(/\/targets\/provider%2Fa$/);
    for (const [url] of fetcher.mock.calls.slice(1)) {
      const params = new URL(url).searchParams;
      expect(Object.fromEntries(params)).toMatchObject({ organizationId: "org/a", search: "North & East", after: "last/id", first: "0", max: "20" });
    }
  });

  it("loads passive target inspection within the selected organization", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ providerType: "oidc", status: "READY", clientSecretRotationSupported: false, certificateChangesSupported: false, endpoints: {} }));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await expect(api.inspectTarget("target/a", "org-a")).resolves.toMatchObject({ status: "READY" });
    expect(fetchMock.mock.calls[0][0]).toBe("https://keycloak.example/admin/realms/customer/idp-setup-links/targets/target%2Fa/inspection?organizationId=org-a");
    expect(fetchMock.mock.calls[0][1].method).toBe("GET");
  });

  it("creates a rotation link by immutable target id", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ id: "link" }, 201));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);

    await api.createLink({
      purpose: "ROTATE_CREDENTIALS",
      targetIdentityProviderId: "internal-id",
      expirationSeconds: 3600,
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({
      purpose: "ROTATE_CREDENTIALS",
      targetIdentityProviderId: "internal-id",
      expirationSeconds: 3600,
    });
  });

  it("uses bounded pagination for setup links", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      json({ items: [], total: 0, first: 25, max: 25 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);

    await expect(api.listLinks(25, 25)).resolves.toMatchObject({
      first: 25,
      max: 25,
    });
    expect(fetchMock.mock.calls[0][0]).toContain("?first=25&max=25");
  });

  it("sends the selected status to the server for filtering before pagination", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ items: [], total: 0, first: 0, max: 50 }));
    vi.stubGlobal("fetch", fetchMock);
    await new AdminApi("https://keycloak.example", "customer", keycloak).listLinks(0, 50, "FAILED");
    const url = new URL(fetchMock.mock.calls[0][0]);
    expect(url.searchParams.get("status")).toBe("FAILED");
  });

  it("requests open links independently of literal lifecycle status while retaining scope filters", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => json({ items: [], total: 0, first: 0, max: 10 }));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await api.listLinks(0, 10, undefined, { activeOnly: true, organizationId: "org/a", connectionId: "native-id" });
    const open = new URL(fetchMock.mock.calls[0][0]);
    expect(open.searchParams.get("activeOnly")).toBe("true");
    expect(open.searchParams.has("status")).toBe(false);
    expect(open.searchParams.get("organizationId")).toBe("org/a");
    expect(open.searchParams.get("connectionId")).toBe("native-id");
    await api.listLinks(0, 10, "ACTIVE", { activeOnly: false, realmOnly: true });
    const literal = new URL(fetchMock.mock.calls[1][0]);
    expect(literal.searchParams.get("status")).toBe("ACTIVE");
    expect(literal.searchParams.has("activeOnly")).toBe(false);
    expect(literal.searchParams.get("realmOnly")).toBe("true");
  });

  it("does not turn an authorization failure into an empty organization list", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        json(
          {
            errorDescription: "Setup-link administration access denied",
            correlationId: "request-id",
          },
          403,
        ),
      ),
    );
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);

    await expect(api.listOrganizations()).rejects.toBeInstanceOf(AdminApiError);
  });

  it("previews a frozen profile revision before issuing a link", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ profileId: "p", profileRevision: 3, policyHash: "hash" }));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await api.previewProfile("p", { organizationId: "org", revision: 3, protocols: ["oidc"], ttlSeconds: 3600, requireTwoSuccessfulTests: true });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("https://keycloak.example/admin/realms/customer/idp-setup-links/profiles/p/preview");
    expect(JSON.parse(String(init.body))).toEqual({ organizationId: "org", revision: 3, protocols: ["oidc"], ttlSeconds: 3600, requireTwoSuccessfulTests: true });
  });

  it("previews the authorized realm default without reading owner settings", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json({ profileId: null, profileRevision: 1, policyHash: "hash" }));
    vi.stubGlobal("fetch", fetchMock);
    await new AdminApi("https://keycloak.example", "customer", keycloak).previewDefaultProfile({ organizationId: "org" });
    expect(fetchMock.mock.calls[0][0]).toBe("https://keycloak.example/admin/realms/customer/idp-setup-links/profiles/preview");
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({ organizationId: "org" });
  });

  it("has no provider-specific directory client authority", () => {
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    for (const name of ["listDomains", "challengeDomain", "verifyDomain", "revokeDomain", "publishDomainRouting", "overrideDomain", "listDirectories", "getDirectory", "createDirectory", "rotateDirectory", "changeDirectory", "syncDirectory"]) {
      expect(api).not.toHaveProperty(name);
    }
  });

  it("keeps support correlation code separate from server error text", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json({ errorDescription: "unsafe <script>", correlationId: "abc-123" }, 412)));
    const api = new AdminApi("https://keycloak.example", "customer", keycloak);
    await expect(api.listProfiles()).rejects.toMatchObject({ status: 412, correlationId: "abc-123" });
  });
  it("renders a safe support code without echoing a server error body", () => {
    expect(safeAdminError(new AdminApiError("<script>secret</script>", 409, "abc-123"), "Could not save profile.")).toBe("Could not save profile. Support code: abc-123");
  });
});


it("uses the frozen realm configuration routes and compare-and-set notification body", async () => {
  const fetchMock = vi.fn().mockImplementation(async () => json({ platformOwner: true })); vi.stubGlobal("fetch", fetchMock);
  const api = new AdminApi("https://keycloak.example", "customer", keycloak);
  await api.getAccess(); await api.getConfiguration(); await api.saveNotification({ expectedId: "target", expectedRevision: 4, url: null });
  expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(["https://keycloak.example/admin/realms/customer/idp-setup-links/access", "https://keycloak.example/admin/realms/customer/idp-setup-links/configuration", "https://keycloak.example/admin/realms/customer/idp-setup-links/configuration/notification"]);
  expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({ expectedId: "target", expectedRevision: 4, url: null }); vi.unstubAllGlobals();
});
it.each([
  ["organization_required", 400, /requires an organization.*domain verification.*choose/i],
  ["static_certificate_verification_required", 400, /verify signatures.*configured certificates/i],
  ["notification_history_limit", 409, /retained.*notification.*cleanup/i],
  [undefined, 429, /wait 60 seconds/i],
])("gives safe actionable configuration/quota guidance for %s", (code, status, message) => {
  expect(safeAdminError(new AdminApiError("secret-value", status, undefined, code as string | undefined), "Failed")).toMatch(message);
});


it("adds organization associations using an immutable encoded connection ID", async () => {
  const fetchMock = vi.fn().mockResolvedValue(json({ organizationIds: ["a", "b"] })); vi.stubGlobal("fetch", fetchMock);
  await new AdminApi("https://keycloak.example", "customer", keycloak).addConnectionOrganizations("provider/a", ["b"]);
  expect(fetchMock.mock.calls[0][0]).toBe("https://keycloak.example/admin/realms/customer/idp-setup-links/connections/provider%2Fa/organizations");
  expect(fetchMock.mock.calls[0][1].method).toBe("POST");
  expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ organizationIds: ["b"] });
  vi.unstubAllGlobals();
});

it("explains unsupported shared domain rules without echoing server error text", () => {
  expect(safeAdminError(new AdminApiError("secret", 400, undefined, "shared_domain_policy_unsupported"), "Failed")).toMatch(/Multiple organizations.*without DNS verification.*no domain overrides/);
});
