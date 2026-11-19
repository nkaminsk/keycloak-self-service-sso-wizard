import "@testing-library/jest-dom/vitest";

import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AdminApi } from "./api";
import { OrganizationConnectionsWorkspace } from "./OrganizationConnectionsWorkspace";
import { CreateLinkModal } from "./CreateLinkModal";

afterEach(cleanup);

const organizations = [
  { id: "a", name: "Acme", domains: [] },
  { id: "b", name: "Beta", domains: [] },
];

function modal(provisioningAvailable: boolean, api: AdminApi) {
  render(
    <CreateLinkModal api={api} allowRealmWide organizations={organizations}
      provisioningAvailable={provisioningAvailable} onCreated={vi.fn()} onClose={vi.fn()} />,
  );
}

describe("create link provisioning option", () => {
  it("is hidden when the server does not offer provisioning", async () => {
    modal(false, { createLink: vi.fn() } as unknown as AdminApi);
    await userEvent.setup().click(screen.getByRole("checkbox", { name: "Acme" }));
    expect(screen.queryByRole("checkbox", { name: "Include provisioning" })).not.toBeInTheDocument();
  });

  it("is offered for realm-wide links and hidden for shared links", async () => {
    const user = userEvent.setup();
    modal(true, { createLink: vi.fn() } as unknown as AdminApi);
    expect(screen.getByRole("checkbox", { name: "Include provisioning" })).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.click(screen.getByRole("checkbox", { name: "Beta" }));
    expect(screen.queryByRole("checkbox", { name: "Include provisioning" })).not.toBeInTheDocument();
  });

  it("sends provisioning on a realm-wide link without an organization", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
    modal(true, api);
    await user.click(screen.getByRole("checkbox", { name: "Include provisioning" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    const body = vi.mocked(api.createLink).mock.calls[0][0] as Record<string, unknown>;
    expect(body.provisioning).toEqual({ scopes: ["delete:users", "get:users", "patch:users", "post:users", "put:users"], tokenLifetimeDays: 365 });
    expect(body.organizationId).toBeUndefined();
    expect(body).not.toHaveProperty("organizationIds");
  });

  it("sends provisioning only when it is switched on", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
    modal(true, api);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(vi.mocked(api.createLink).mock.calls[0][0]).not.toHaveProperty("provisioning");

    cleanup();
    const second = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
    modal(true, second);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.click(screen.getByRole("checkbox", { name: "Include provisioning" }));
    await user.click(screen.getByRole("checkbox", { name: "Read groups" }));
    await user.click(screen.getByRole("checkbox", { name: "Create groups" }));
    await user.click(screen.getByRole("checkbox", { name: "Delete users" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(second.createLink).toHaveBeenCalledWith(expect.objectContaining({
      organizationId: "a",
      provisioning: { scopes: ["get:groups", "get:users", "patch:users", "post:groups", "post:users", "put:users"], tokenLifetimeDays: 365 },
    }));
  });

  it("requires at least one user permission, as a directory cannot provision without one", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn() } as unknown as AdminApi;
    modal(true, api);
    await user.click(screen.getByRole("checkbox", { name: "Include provisioning" }));
    for (const name of ["Read users", "Create users", "Replace users", "Update users", "Delete users"])
      await user.click(screen.getByRole("checkbox", { name }));
    await user.click(screen.getByRole("checkbox", { name: "Read groups" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getByText("Allow at least one operation on users.")).toBeInTheDocument();
    expect(api.createLink).not.toHaveBeenCalled();
  });

  it("blocks token lifetimes outside 1 to 366 days", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn() } as unknown as AdminApi;
    modal(true, api);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.click(screen.getByRole("checkbox", { name: "Include provisioning" }));
    const lifetime = screen.getByRole("spinbutton", { name: "Token lifetime (days)" });
    await user.clear(lifetime);
    await user.type(lifetime, "367");
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).not.toHaveBeenCalled();
    expect(screen.getByText("Enter a whole number of days from 1 to 366.")).toBeInTheDocument();
  });
});

describe("connection provisioning status", () => {
  it("shows the token expiry and disables provisioning once", async () => {
    const user = userEvent.setup();
    const api = {
      listOrganizations: vi.fn().mockResolvedValue(organizations),
      listConnections: vi.fn().mockResolvedValue({
        items: [{ id: "c1", alias: "acme-sso", displayName: "Acme SSO", providerType: "oidc", organizationIds: ["a"],
          shared: false, updateAllowed: true, enabled: true, linkOrganizationsAllowed: false,
          provisioningState: "ACTIVE", provisioningTokenExpiresAt: 1_800_000_000, provisioningConnectionId: "directory" }],
        total: 1, first: 0, max: 20,
      }),
      disableProvisioning: vi.fn().mockResolvedValue(undefined),
    } as unknown as AdminApi;
    const props = { api, organizationsEnabled: true, allowRealmWide: true, onNew: vi.fn(), onUpdate: vi.fn() };
    const { rerender } = render(<OrganizationConnectionsWorkspace {...props} />);
    await user.click(await screen.findByRole("button", { name: "View connections for Acme" }));
    await waitFor(() => expect(screen.getByText(/Provisioning on · expires/)).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Disable provisioning" })).not.toBeInTheDocument();
    rerender(<OrganizationConnectionsWorkspace {...props} provisioningAvailable />);
    await user.click(screen.getByRole("button", { name: "Disable provisioning" }));
    const confirmation = await screen.findByRole("dialog", { name: "Disable provisioning?" });
    expect(confirmation).toHaveTextContent("Acme SSO");
    expect(confirmation).toHaveTextContent("Acme");
    expect(api.disableProvisioning).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Disable permanently" }));
    expect(api.disableProvisioning).toHaveBeenCalledTimes(1);
    expect(api.disableProvisioning).toHaveBeenCalledWith("c1", "directory");
  });
});

describe("login-page presentation chosen by the issuer", () => {
  it("hides new connections from the login page unless the issuer shows them", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
    modal(false, api);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    const body = vi.mocked(api.createLink).mock.calls[0][0] as Record<string, unknown>;
    expect(body.showOnLoginPage).toBe(false);
    expect(body).not.toHaveProperty("connectionDisplayName");
  });

  it("sends the issuer's display name and login-page button", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
    modal(false, api);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.type(screen.getByRole("textbox", { name: "Connection display name" }), "  Acme Workforce ");
    await user.click(screen.getByRole("checkbox", { name: "Show as a button on the login page" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(vi.mocked(api.createLink).mock.calls[0][0]).toMatchObject({ connectionDisplayName: "Acme Workforce", showOnLoginPage: true });
  });

  it("limits display names to 80 characters of plain text", async () => {
    const user = userEvent.setup();
    const api = { createLink: vi.fn() } as unknown as AdminApi;
    modal(false, api);
    await user.click(screen.getByRole("checkbox", { name: "Acme" }));
    await user.type(screen.getByRole("textbox", { name: "Connection display name" }), "<b>Acme</b>");
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getAllByText("Use up to 80 characters of plain text, without < or >.").length).toBeGreaterThan(0);
    expect(api.createLink).not.toHaveBeenCalled();
  });
});
