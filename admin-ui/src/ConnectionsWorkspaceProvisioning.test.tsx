import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type Keycloak from "keycloak-js";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi, WorkspaceApi } from "./api";
import { ConnectionsWorkspace } from "./ConnectionsWorkspace";

afterEach(cleanup);

const realm = { id: "realm-id", name: "acme", displayName: null };
const row = (id: string, provisioningState: string | null, provisioningTokenExpiresAt: number | null) => ({
  connection: { id, alias: id, displayName: null, providerType: "saml", organizationIds: [], shared: false, updateAllowed: false,
    enabled: true, linkOrganizationsAllowed: false, provisioningState, provisioningTokenExpiresAt, provisioningConnectionId: provisioningState ? "directory" : null },
  realm, organizations: [], organizationsEnabled: true,
});

it("shows provisioning status across realms", async () => {
  const api = { connections: vi.fn().mockResolvedValue({ items: [row("provisioned", "ACTIVE", 1_900_000_000), row("plain", null, null)], total: 2, first: 0, max: 20 }) } as unknown as WorkspaceApi;
  render(<ConnectionsWorkspace api={api} query={{}} serverBaseUrl="https://host" keycloak={{} as Keycloak} refreshKey={0} onUpdate={vi.fn()} onDenied={vi.fn()} />);
  const badges = await screen.findAllByText(/Provisioning on · expires/);
  expect(badges).toHaveLength(1);
  expect(badges[0]).toHaveTextContent(new Date(1_900_000_000 * 1000).toLocaleDateString());
});

it.each([["ACTIVE", "Provisioning on", "Disable provisioning"], ["RECOVERY_REQUIRED", "Provisioning needs recovery", "Disable / reconcile"],
  ["DISABLING", "Provisioning cleanup in progress", "Resume disable"],
  ["DRAFT", "Provisioning setup in progress", "Disable provisioning"]])("offers the owner action for %s", async (state, status, action) => {
  const item = row("northstar-sso", state, null);
  const org = { id: "org", name: "Northstar Engineering", alias: "engineering", realm };
  const scoped = { ...item, connection: { ...item.connection, displayName: "Northstar Directory", organizationIds: [org.id] }, organizations: [org] };
  const api = { connections: vi.fn().mockResolvedValue({ items: [scoped], total: 1, first: 0, max: 20 }) } as unknown as WorkspaceApi;
  const disableProvisioning = vi.fn().mockResolvedValue(undefined);
  const provisioningApi = { disableProvisioning } as unknown as AdminApi;
  render(<ConnectionsWorkspace api={api} query={{ realmId: realm.id }} serverBaseUrl="https://host" keycloak={{} as Keycloak}
    refreshKey={0} provisioningApi={provisioningApi} onUpdate={vi.fn()} />);
  expect(await screen.findByText(status)).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: action }));
  if (state !== "DISABLING") {
    const modal = screen.getByRole("dialog", { name: "Disable provisioning?" });
    for (const detail of ["Northstar Directory", "Northstar Engineering", "directory", "permanently", "organization and group access"]) {
      expect(modal).toHaveTextContent(detail);
    }
    expect(disableProvisioning).not.toHaveBeenCalled();
    await userEvent.click(within(modal).getByRole("button", { name: "Cancel" }));
    expect(disableProvisioning).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: action }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Disable permanently" }));
  }
  expect(disableProvisioning).toHaveBeenCalledExactlyOnceWith("northstar-sso", "directory");
});
