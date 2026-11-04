import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi } from "./api";
import { OrganizationWorkspace } from "./OrganizationWorkspace";

afterEach(cleanup);
const organizations = [{ id: "org-a", name: "Customer A", domains: [] }];
function apiMock() {
  return {
    listIntegrationEvents: vi.fn().mockResolvedValue([{ id: "realm", organizationId: null, resourceId: "realm-connection", category: "SETUP", status: "ACTIVE", occurredAt: 100 }]),
    listDeliveries: vi.fn().mockResolvedValue([]),
    outboxStatus: vi.fn().mockResolvedValue({ pending: 0, retrying: 0, leased: 0, delivered: 0, failed: 0, expired: 0, oldestOutstandingAt: null, policy: { historyDays: 30, expiryDays: 7 } }),
  };
}
it.each([{ directory: organizations }, { directory: [] }])("loads the whole current realm immediately with organization directory $directory", async ({ directory }) => {
  const api = apiMock();
  render(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={directory} />);
  expect(await screen.findByText("realm-connection")).toBeVisible();
  expect(api.listIntegrationEvents).toHaveBeenCalledWith(undefined);
  expect(api.listDeliveries).toHaveBeenCalledWith(undefined);
  expect(api.outboxStatus).toHaveBeenCalledWith(undefined);
});
it("lets owners filter by organization and return to all current realm events", async () => {
  const api = apiMock(); const user = userEvent.setup();
  render(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={organizations} />);
  await screen.findByText("realm-connection");
  const filter = screen.getByRole("combobox", { name: "Notification history organization" });
  const all = (screen.getByRole("option", { name: "All organizations and realm" }) as HTMLOptionElement).value;
  await user.selectOptions(filter, "org-a");
  await waitFor(() => expect(api.listIntegrationEvents).toHaveBeenLastCalledWith("org-a"));
  await user.selectOptions(filter, all);
  await waitFor(() => expect(api.listIntegrationEvents).toHaveBeenLastCalledWith(undefined));
  expect(api.outboxStatus).toHaveBeenLastCalledWith(undefined);
});
it("resets the organization filter when the authenticated API context changes", async () => {
  const api = apiMock(); const user = userEvent.setup();
  const view = render(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={organizations} />);
  await screen.findByText("realm-connection");
  await user.selectOptions(screen.getByRole("combobox", { name: "Notification history organization" }), "org-a");
  await waitFor(() => expect(api.listIntegrationEvents).toHaveBeenLastCalledWith("org-a"));
  const next = apiMock(); view.rerender(<OrganizationWorkspace api={next as unknown as AdminApi} organizations={[]} />);
  await waitFor(() => expect(next.listIntegrationEvents).toHaveBeenLastCalledWith(undefined));
});
it("loads realm history with Organizations disabled without offering or querying the directory", async () => {
  const api = { ...apiMock(), listOrganizations: vi.fn().mockRejectedValue(new Error("Organizations are disabled")) };
  render(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={organizations} organizationsEnabled={false} />);
  expect(await screen.findByText("realm-connection")).toBeVisible();
  expect(api.listIntegrationEvents).toHaveBeenCalledWith(undefined);
  expect(api.listDeliveries).toHaveBeenCalledWith(undefined);
  expect(api.outboxStatus).toHaveBeenCalledWith(undefined);
  expect(screen.queryByRole("combobox", { name: "Notification history organization" })).not.toBeInTheDocument();
  expect(screen.queryByRole("textbox", { name: "Search organizations for notification history organization" })).not.toBeInTheDocument();
  expect(api.listOrganizations).not.toHaveBeenCalled();
});
it("returns to realm history and discards an in-flight organization response when Organizations becomes disabled", async () => {
  const api = apiMock(); const user = userEvent.setup();
  const view = render(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={organizations} />);
  await screen.findByText("realm-connection");
  let resolve!: (rows: unknown[]) => void;
  api.listIntegrationEvents.mockImplementationOnce(() => new Promise(yes => { resolve = yes; }));
  await user.selectOptions(screen.getByRole("combobox", { name: "Notification history organization" }), "org-a");
  await waitFor(() => expect(api.listIntegrationEvents).toHaveBeenLastCalledWith("org-a"));
  view.rerender(<OrganizationWorkspace api={api as unknown as AdminApi} organizations={organizations} organizationsEnabled={false} />);
  await waitFor(() => expect(api.listIntegrationEvents).toHaveBeenLastCalledWith(undefined));
  expect(await screen.findByText("realm-connection")).toBeVisible();
  await act(async () => resolve([{ id: "old", organizationId: "org-a", resourceId: "stale-org-connection", category: "SETUP", status: "ACTIVE", occurredAt: 200 }]));
  expect(screen.queryByText("stale-org-connection")).not.toBeInTheDocument();
});
