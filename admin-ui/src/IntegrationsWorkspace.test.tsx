import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi } from "./api";
import { IntegrationsWorkspace } from "./IntegrationsWorkspace";
afterEach(cleanup);
const health = { pending: 3, retrying: 2, leased: 1, delivered: 4, failed: 5, expired: 6, oldestOutstandingAt: 1800000000, oldestOutstandingAgeSeconds: 120, enabledDestinations: 1, totalDestinations: 8, policy: { historyDays: 14, expiryDays: 3, enabledTargetLimit: 1, totalTargetLimit: 20 } };
function apiMock() { return { outboxStatus: vi.fn().mockResolvedValue(health), listIntegrationEvents: vi.fn().mockResolvedValue([{ id: "event", resourceId: "connection", category: "SETUP", status: "ACTIVE", occurredAt: 1800000000 }]), listDeliveries: vi.fn().mockResolvedValue([]), integrationSettings: vi.fn(), listWebhooks: vi.fn(), createWebhook: vi.fn(), disableWebhook: vi.fn() }; }
it("keeps organization history read-only without redundant cross-tab navigation", async () => {
  const api = apiMock(); render(<IntegrationsWorkspace api={api as unknown as AdminApi} organizationId="org" />);
  expect(await screen.findByText("SETUP")).toBeInTheDocument();
  expect(screen.queryByRole("textbox")).not.toBeInTheDocument(); expect(screen.queryByText(/additional destinations/)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Open Plugin settings" })).not.toBeInTheDocument();
  expect(api.integrationSettings).not.toHaveBeenCalled(); expect(api.listWebhooks).not.toHaveBeenCalled(); expect(api.createWebhook).not.toHaveBeenCalled(); expect(api.disableWebhook).not.toHaveBeenCalled();
});
it("shows scoped delivery health and refreshes without advertising multiple destinations", async () => {
  const api = apiMock(); api.outboxStatus.mockResolvedValueOnce(health).mockResolvedValue({ ...health, pending: 0, oldestOutstandingAt: null });
  render(<IntegrationsWorkspace api={api as unknown as AdminApi} organizationId="selected-org" />);
  const region = await screen.findByRole("region", { name: "Webhook delivery health" });
  expect(await within(region).findByText(/Pending: 3.*Retrying: 2.*Sending: 1/)).toBeInTheDocument();
  expect(within(region).getByText(/Delivered: 4.*Failed: 5.*Expired: 6/)).toBeInTheDocument();
  expect(within(region).getByText(/Oldest outstanding event: 120 seconds/)).toBeInTheDocument();
  expect(within(region).getByText(/History: 14 days.*Delivery window: 3 days/)).toBeInTheDocument();
  expect(within(region).queryByText(/of .* enabled/)).not.toBeInTheDocument();
  await userEvent.setup().click(screen.getByRole("button", { name: "Refresh status" })); expect(await within(region).findByText(/No outstanding deliveries/)).toBeInTheDocument();
  expect(api.outboxStatus).toHaveBeenLastCalledWith("selected-org");
});
it("discards late organization history after a scope switch", async () => {
  let resolve!: (rows: unknown[]) => void; const api = apiMock(); api.listIntegrationEvents.mockImplementationOnce(() => new Promise(yes => { resolve = yes; }));
  const view = render(<IntegrationsWorkspace api={api as unknown as AdminApi} organizationId="old" />);
  view.rerender(<IntegrationsWorkspace api={api as unknown as AdminApi} organizationId="new" />); await screen.findByText("SETUP");
  await act(async () => resolve([{ id: "old", resourceId: "old-secret-scope", category: "OLD", status: "ACTIVE", occurredAt: 1800000000 }]));
  expect(screen.queryByText("old-secret-scope")).not.toBeInTheDocument();
});
it("loads current realm history by default and orders events and deliveries by event time", async () => {
  const api = apiMock();
  api.listIntegrationEvents.mockResolvedValue([
    { id: "old", organizationId: "org-a", resourceId: "old-connection", category: "SETUP", status: "ACTIVE", occurredAt: 100 },
    { id: "realm", organizationId: null, resourceId: "realm-connection", category: "SETUP", status: "ACTIVE", occurredAt: 300 },
    { id: "new", organizationId: "org-b", resourceId: "new-connection", category: "SETUP", status: "ACTIVE", occurredAt: 200 },
  ]);
  api.listDeliveries.mockResolvedValue([
    { id: "old", eventId: "old", organizationId: "org-a", webhookId: "older-delivery", state: "RETRY", attempts: 4, nextAttemptAt: 900, occurredAt: 100, lastHttpStatus: 500 },
    { id: "realm", eventId: "realm", organizationId: null, webhookId: "realm-delivery", state: "DELIVERED", attempts: 1, nextAttemptAt: 300, occurredAt: 300, lastHttpStatus: 204 },
  ] as never);
  render(<IntegrationsWorkspace api={api as unknown as AdminApi} />);
  const events = await screen.findByRole("region", { name: "Recent events" });
  expect((await within(events).findAllByRole("row")).slice(1).map(row => within(row).getAllByRole("cell")[1].textContent)).toEqual(["realm-connection", "new-connection", "old-connection"]);
  const deliveries = screen.getByRole("region", { name: "Webhook deliveries" });
  expect(within(deliveries).getAllByRole("row").slice(1).map(row => within(row).getAllByRole("cell")[1].textContent)).toEqual(["realm-delivery", "older-delivery"]);
  expect(within(events).getByText("Realm")).toBeVisible();
  expect(within(events).getByText("org-a")).toBeVisible();
  expect(api.listIntegrationEvents).toHaveBeenCalledWith(undefined);
  expect(api.listDeliveries).toHaveBeenCalledWith(undefined);
  expect(api.outboxStatus).toHaveBeenCalledWith(undefined);
});
