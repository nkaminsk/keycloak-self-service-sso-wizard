import { afterEach, expect, it, vi } from "vitest";
import type Keycloak from "keycloak-js";
import { AdminApi, WorkspaceApi } from "./api";

const keycloak = { token: "test-token", updateToken: vi.fn().mockResolvedValue(false) } as unknown as Keycloak;
afterEach(() => vi.unstubAllGlobals());

it("uses instance profile routes and sends only writable settings fields", async () => {
  const fetchMock = vi.fn().mockImplementation(async (_url, init) => init.method === "PUT"
    ? new Response(null, { status: 204 })
    : new Response(JSON.stringify([]), { headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetchMock);
  const api = new AdminApi("https://id.example", "master", keycloak, "INSTANCE");
  await api.listProfiles(undefined, true, 20, 20);
  await api.getProfileSettings();
  await api.saveProfileSettings({ completionOrigins: ["https://app.example"], defaultProfileId: "shared", defaultProfileRevision: 2, supportUrl: "https://app.example/help", returnUrl: null, inheritedSupportUrl: "https://ignored.example/help", inheritedReturnUrl: "https://ignored.example/app",
    inheritedDefaultProfileId: "ignored", inheritedDefaultProfileName: "Derived", inheritedDefaultProfileRevision: 1,
    effectiveCompletionOrigins: ["https://different.example"] });
  expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
    "https://id.example/admin/realms/master/idp-setup-links/workspace/profiles?first=20&max=20&includeDisabled=true",
    "https://id.example/admin/realms/master/idp-setup-links/workspace/profiles/settings",
    "https://id.example/admin/realms/master/idp-setup-links/workspace/profiles/settings",
  ]);
  expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({ completionOrigins: ["https://app.example"], defaultProfileId: "shared", defaultProfileRevision: 2, supportUrl: "https://app.example/help", returnUrl: null });
});

it("keeps instance assets separate and reuses an administration client per authenticated workspace", async () => {
  const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: "shared-image" }), { headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetchMock);
  const workspace = new WorkspaceApi("https://id.example", "master", keycloak);
  expect(workspace.instanceProfilesApi()).toBe(workspace.instanceProfilesApi());
  await workspace.instanceProfilesApi().uploadBrandAsset(new File(["image"], "logo.png", { type: "image/png" }));
  expect(fetchMock.mock.calls[0][0]).toBe("https://id.example/admin/realms/master/idp-setup-links/workspace/profiles/assets");
  expect(fetchMock.mock.calls[0][1].headers["Content-Type"]).toBe("application/octet-stream");
});
