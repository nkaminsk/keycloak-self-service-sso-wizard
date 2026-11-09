import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { ActivityWorkspace } from "./ActivityWorkspace";
import type { WorkspaceApi } from "./api";
import type { WorkspaceActivity } from "./types";
const event: WorkspaceActivity = { id: "audit-id", realm: { id: "realm-id", name: "realm", displayName: null }, organization: { id: "deleted-id", name: null, alias: null, realm: { id: "realm-id", name: "realm", displayName: null } }, linkOrganizations: [], setupLinkId: null, connectionId: null, connectionAlias: null, actorId: null, eventType: "LINK_ISSUED", outcome: "SUCCESS", errorCategory: null, createdAt: 1800000000 };
function apiFor(item = event) {
 return { activity: vi.fn().mockResolvedValue({ items: [item], total: 21, first: 0, max: 20 }), activityDetail: vi.fn().mockResolvedValue({ event: item, deliveries: [{ id: "delivery-id", eventId: item.id, webhookId: "destination-id", destinationUrl: "https://hooks.example.com/customer/sso", state: "DELIVERED", attempts: 2, lastHttpStatus: 204, completedAt: 1800000100 }], deliveryCorrelationAvailable: true }) } as unknown as WorkspaceApi;
}
afterEach(cleanup);
it("names provisioning turned on in plain words", async () => {
 render(<ActivityWorkspace api={apiFor({ ...event, eventType: "PROVISIONING_ENABLED" })} />);
 const grid = await screen.findByRole("grid", { name: "Setup activity" });
 expect(within(grid).getByText(/Provisioning turned on/)).toBeInTheDocument();
 expect(within(grid).queryByText(/PROVISIONING_ENABLED/)).not.toBeInTheDocument();
});
it("condenses the selected list while retaining scope, result and timestamp context and restores its columns on close", async () => {
 const item = { ...event, connectionAlias: "Customer SSO" };
 render(<ActivityWorkspace api={apiFor(item)} />);
 const grid = await screen.findByRole("grid", { name: "Setup activity" });
 expect(within(grid).getByRole("columnheader", { name: "When" })).toBeInTheDocument();
 const view = within(grid).getByRole("button", { name: "View event" });
 expect(view).toHaveTextContent(/^View$/);
 await userEvent.click(view);
 expect(within(grid).queryByRole("columnheader", { name: "Connection / scope" })).not.toBeInTheDocument();
 expect(within(grid).queryByRole("columnheader", { name: "When" })).not.toBeInTheDocument();
 expect(within(grid).getByText(/Customer SSO/)).toBeInTheDocument();
 expect(within(grid).getByText("Succeeded")).toBeInTheDocument();
 expect(within(grid).getByRole("time")).toHaveAttribute("dateTime", "2027-01-15T08:00:00.000Z");
 const detail = await screen.findByRole("complementary", { name: "Activity details" });
 expect(await within(detail).findByText("Customer SSO")).toBeInTheDocument();
 await userEvent.click(within(detail).getByRole("button", { name: "Close event details" }));
 expect(within(grid).getByRole("columnheader", { name: "Connection / scope" })).toBeInTheDocument();
 expect(within(grid).getByRole("columnheader", { name: "When" })).toBeInTheDocument();
});
it("keeps deleted metadata identifiable, discloses exact delivery secondarily and pages audit rows", async () => {
 const api = apiFor(); render(<ActivityWorkspace api={api} />);
 const grid = await screen.findByRole("grid", { name: "Setup activity" });
 expect(within(grid).getByText(/Deleted organization/)).toBeInTheDocument();
 await userEvent.click(within(grid).getByRole("button", { name: "View event" }));
 const detail = await screen.findByRole("complementary", { name: "Activity details" });
 await within(detail).findByText("deleted-id");
 const disclosure = within(detail).getByText("Notification delivery").closest("details")!;
 expect(disclosure).not.toHaveAttribute("open");
 await userEvent.click(within(detail).getByText("Notification delivery"));
 expect(disclosure).toHaveAttribute("open");
 expect(disclosure).toHaveTextContent("DELIVERED"); expect(disclosure).toHaveTextContent("204");
 expect(within(disclosure).getByText("https://hooks.example.com/customer/sso")).toBeInTheDocument();
 expect(within(disclosure).getByText("destination-id")).toBeInTheDocument();
 await userEvent.click(screen.getByRole("button", { name: "Next activity page" }));
 await waitFor(() => expect(api.activity).toHaveBeenLastCalledWith({ first: 20, max: 20 }));
});
it("drops selected event details immediately when an outcome or scope filter changes", async () => {
 const api = apiFor();
 const view = render(<ActivityWorkspace api={api} query={{ outcome: "SUCCESS" }} />);
 await userEvent.click(await screen.findByRole("button", { name: "View event" }));
 await screen.findByText("deleted-id");
 let resolve!: (value: Awaited<ReturnType<WorkspaceApi["activity"]>>) => void;
 vi.mocked(api.activity).mockImplementation(() => new Promise(yes => { resolve = yes; }));
 view.rerender(<ActivityWorkspace api={api} query={{ outcome: "FAILED" }} />);
 expect(screen.queryByText("deleted-id")).not.toBeInTheDocument();
 await act(async () => resolve({ items: [], total: 0, first: 0, max: 20 }));
 expect(screen.queryByRole("complementary")).not.toBeInTheDocument();
});
it.each(["client_secret=very-private", "https://private.test/credential", "FAILURE\nSECRET"])("never renders unsafe category %j", async category => {
 const api = apiFor({ ...event, eventType: "TEST_FAILED", outcome: "FAILED", errorCategory: category });
 render(<ActivityWorkspace api={api} />);
 fireEvent.click(await screen.findByRole("button", { name: "View event" }));
 const detail = await screen.findByRole("complementary");
 await within(detail).findByText("Setup action failed");
 expect(detail).not.toHaveTextContent("very-private");
 expect(detail).not.toHaveTextContent("private.test");
 expect(detail).not.toHaveTextContent("SECRET");
});

it("shows safe lowercase service error categories", async () => {
 const api = apiFor({ ...event, eventType: "TEST_FAILED", outcome: "FAILED", errorCategory: "upstream_timeout" });
 render(<ActivityWorkspace api={api} />);
 await userEvent.click(await screen.findByRole("button", { name: "View event" }));
 expect(await screen.findByText("upstream_timeout")).toBeInTheDocument();
});
it("requests only the first activity page when filters change from a later page", async () => {
 const api = apiFor();
 const view = render(<ActivityWorkspace api={api} query={{ outcome: "SUCCESS" }} />);
 await userEvent.click(await screen.findByRole("button", { name: "Next activity page" }));
 await waitFor(() => expect(api.activity).toHaveBeenLastCalledWith({ outcome: "SUCCESS", first: 20, max: 20 }));
 vi.mocked(api.activity).mockClear();
 view.rerender(<ActivityWorkspace api={api} query={{ outcome: "FAILED" }} />);
 await screen.findByRole("grid", { name: "Setup activity" });
 expect(vi.mocked(api.activity).mock.calls).toEqual([[{ outcome: "FAILED", first: 0, max: 20 }]]);
});
it("distinguishes an unavailable historical link scope from a known realm connection", async () => {
 const api = apiFor({ ...event, linkOrganizations: null });
 render(<ActivityWorkspace api={api} />);
 await userEvent.click(await screen.findByRole("button", { name: "View event" }));
 const detail = await screen.findByRole("complementary", { name: "Activity details" });
 await within(detail).findByText("Scope unavailable");
 expect(detail).toHaveTextContent("deleted-id");
 expect(detail).not.toHaveTextContent("Realm Connection (no orgs)");
});
