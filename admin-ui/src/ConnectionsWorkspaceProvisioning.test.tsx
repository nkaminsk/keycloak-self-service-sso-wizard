import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type Keycloak from "keycloak-js";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi, WorkspaceApi } from "./api";
import { ConnectionsWorkspace } from "./ConnectionsWorkspace";

afterEach(cleanup);

const realm = { id: "realm-id", name: "acme", displayName: null };
const row = (id: string, provisioningState: string | null, provisioningTokenExpiresAt: number | null) => ({
  connection: { id, alias: id, displayName: null, providerType: "saml", organizationIds: [], shared: false, updateAllowed: false,
    enabled: true, linkOrganizationsAllowed: false, provisioningState, provisioningTokenExpiresAt },
  realm, organizations: [], organizationsEnabled: true,
});

it("shows provisioning status across realms", async () => {
  const api = { connections: vi.fn().mockResolvedValue({ items: [row("provisioned", "ACTIVE", 1_900_000_000), row("plain", null, null)], total: 2, first: 0, max: 20 }) } as unknown as WorkspaceApi;
  render(<ConnectionsWorkspace api={api} query={{}} serverBaseUrl="https://host" keycloak={{} as Keycloak} refreshKey={0} onUpdate={vi.fn()} onDenied={vi.fn()} />);
  const badges = await screen.findAllByText(/Provisioning on · expires/);
  expect(badges).toHaveLength(1);
  expect(badges[0]).toHaveTextContent(new Date(1_900_000_000 * 1000).toLocaleDateString());
});

it("offers reconciliation for a recovery-required provisioning connection", async () => {
  const api = { connections: vi.fn().mockResolvedValue({ items: [row("needs-recovery", "RECOVERY_REQUIRED", null)], total: 1, first: 0, max: 20 }) } as unknown as WorkspaceApi;
  const disableProvisioning = vi.fn().mockResolvedValue(undefined);
  const provisioningApi = { disableProvisioning } as unknown as AdminApi;
  render(<ConnectionsWorkspace api={api} query={{ realmId: realm.id }} serverBaseUrl="https://host" keycloak={{} as Keycloak}
    refreshKey={0} provisioningApi={provisioningApi} onUpdate={vi.fn()} />);
  expect(await screen.findByText("Provisioning needs recovery")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Disable / reconcile" }));
  expect(disableProvisioning).toHaveBeenCalledExactlyOnceWith("needs-recovery");
});
