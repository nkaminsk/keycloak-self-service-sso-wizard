import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApiError, type AdminApi } from "./api";
import type { PluginConfiguration, RealmNotificationState, ProfileSummary } from "./types";
import { PluginSettingsWorkspace } from "./PluginSettingsWorkspace";

afterEach(cleanup);
it("approves only existing realm fields without saving unrelated settings", async () => {
  const value = config();
  value.profileSettings = { ...value.profileSettings, availableMappingFields: ["employeeId", "department"], approvedMappingFields: ["department"] };
  const api = { ...mockApi(value), saveMappingFields: vi.fn().mockResolvedValue(undefined) };
  const user = userEvent.setup();
  render(<PluginSettingsWorkspace api={api as unknown as AdminApi} />);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Existing custom user field" }), "employeeId");
  await user.click(screen.getByRole("button", { name: "Approve field" }));
  await user.click(screen.getByRole("button", { name: "Remove department approval" }));
  await user.click(screen.getByRole("button", { name: "Save approved fields" }));
  await waitFor(() => expect(api.saveMappingFields).toHaveBeenCalledWith(["employeeId"]));
  expect(api.saveProfileSettings).not.toHaveBeenCalled();
  expect(await screen.findByText("Approved fields saved. New invitations use this list.")).toBeVisible();
});
it("keeps the instance fallback inherited when realm settings are saved", async () => {
  const value = config();
  value.profileSettings = { ...value.profileSettings, inheritedDefaultProfileId: "shared", inheritedDefaultProfileName: "Company SSO", inheritedDefaultProfileRevision: 2 };
  const api = mockApi(value);
  api.listProfiles.mockResolvedValue([{ id: "shared", name: "Company SSO", scope: "INSTANCE", enabled: true, revision: 2, version: 1 }]);
  render(<PluginSettingsWorkspace api={api as unknown as AdminApi} />);
  expect(await screen.findByRole("option", { name: "Inherit instance default: Company SSO" })).toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Default profile" })).toHaveValue("");
  await userEvent.click(screen.getByRole("button", { name: "Save setup defaults" }));
  expect(api.saveProfileSettings).toHaveBeenCalledWith(expect.objectContaining({ defaultProfileId: null, defaultProfileRevision: null }));
});
it("keeps deployment information independently collapsible below optional realm settings", async () => {
  render(<PluginSettingsWorkspace api={mockApi() as unknown as AdminApi} />);
  const user = userEvent.setup();
  const deployment = (await screen.findByText("Deployment information")).closest("details")!;
  const optional = screen.getByText("Optional realm settings").closest("details")!;
  expect(deployment.parentElement?.closest("details")).toBeNull();
  expect(deployment.open).toBe(false);
  await user.click(screen.getByText("Optional realm settings"));
  expect(optional.open).toBe(true);
  expect(deployment.open).toBe(false);
  await user.click(screen.getByText("Deployment information"));
  expect(screen.getByRole("heading", { name: "Deployment summary" })).toBeVisible();
  await user.click(screen.getByText("Optional realm settings"));
  expect(screen.getByRole("heading", { name: "Deployment summary" })).toBeVisible();
});
const notification: RealmNotificationState = { configured: false, id: null, revision: 0, url: null, available: true };
const config = (): PluginConfiguration => ({ schemaVersion: 1, keycloakVersion: "26.8.2", pluginVersion: "1.0-test", realmName: "customer", setupBaseUrl: "https://sso.example/setup", profileSettings: { completionOrigins: ["https://app.example"], defaultProfileId: null, defaultProfileRevision: null }, notification, deployment: { developmentMode: false, organizationsEnabled: true, publicHttps: true, sharedRateKeyConfigured: true, webhookEncryptionKeyConfigured: false, approvedNotificationOrigins: ["https://hooks.example"], rates: { exchangePerMinute: 20, sessionPerMinute: 60 }, outbox: { historyDays: 30, expiryDays: 7, enabledTargetLimit: 1, totalTargetLimit: 20, workers: 2, cleanupBatch: 100, maxAttemptsPerRun: 100, runBudgetSeconds: 10, cleanupIntervalSeconds: 60, dispatchIntervalSeconds: 5 } } });
function mockApi(configuration = config()) { return { getProfile: vi.fn().mockRejectedValue(new AdminApiError("Missing", 404)), getConfiguration: vi.fn().mockResolvedValue(configuration), listProfiles: vi.fn<() => Promise<ProfileSummary[]>>().mockResolvedValue([]), saveProfileSettings: vi.fn().mockResolvedValue(undefined), saveNotification: vi.fn<AdminApi["saveNotification"]>().mockResolvedValue({ notification: { ...notification, configured: true, id: "new", revision: 1, url: "https://hooks.example/events" }, secret: "fresh-only-secret" }) }; }
async function show(api = mockApi()) {
  const view = render(<PluginSettingsWorkspace api={api as unknown as AdminApi} />);
  await userEvent.setup().click(await screen.findByText("Optional realm settings"));
  return view;
}

it("separates live settings from read-only deployment state and never reads secret values", async () => {
  await show(); await screen.findByRole("heading", { name: "Deployment summary" });
  expect(screen.getByRole("option", { name: "Standard rules (no profile)" })).toBeInTheDocument();
  expect(screen.queryByText(/SCIM|provisioning/i)).not.toBeInTheDocument();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "About backend notification signing" }));
  expect(screen.getByRole("tooltip")).toHaveTextContent(/Notify your application when a connection changes/i);
  await user.click(screen.getByRole("button", { name: "About default profile" }));
  expect(screen.getByRole("tooltip")).toHaveTextContent(/Existing links keep/i);
  expect(screen.getByText(/Shared rate key: Configured/)).toBeInTheDocument();
  expect(screen.getByText(/Notification encryption key: Not configured/)).toBeInTheDocument();
  expect(screen.queryByLabelText(/database|encryption key|rate key/i)).not.toBeInTheDocument();
});
it("validates full HTTPS links inline before saving", async () => {
  const api = mockApi(); await show(api); const user = userEvent.setup();
  const field = await screen.findByRole("textbox", { name: "Support URL" });
  await user.clear(field); await user.type(field, "https://app.example/path?unsafe=1"); await user.click(screen.getByRole("button", { name: "Save setup defaults" }));
  expect(field).toHaveAttribute("aria-invalid", "true"); expect(api.saveProfileSettings).not.toHaveBeenCalled();
});
it("validates notification origin and preserves the entered URL", async () => {
  const api = mockApi(); await show(api); const user = userEvent.setup();
  const field = await screen.findByRole("textbox", { name: "Backend notification URL" });
  await user.type(field, "https://other.example/events"); await user.click(screen.getByRole("button", { name: "Configure notification" }));
  expect(field).toHaveAttribute("aria-invalid", "true"); expect(api.saveNotification).not.toHaveBeenCalled();
});
it("uses ID and revision and erases a newly revealed secret on dismissal", async () => {
  const api = mockApi(); await show(api); const user = userEvent.setup();
  await user.type(await screen.findByRole("textbox", { name: "Backend notification URL" }), "https://hooks.example/events");
  await user.click(screen.getByRole("button", { name: "Configure notification" }));
  expect(await screen.findByText("fresh-only-secret")).toBeInTheDocument();
  expect(api.saveNotification).toHaveBeenCalledWith({ expectedId: null, expectedRevision: 0, url: "https://hooks.example/events" });
  await user.click(screen.getByRole("button", { name: "I have saved the signing secret" }));
  expect(screen.queryByText("fresh-only-secret")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Reload settings" }));
  expect(screen.queryByText("fresh-only-secret")).not.toBeInTheDocument();
});
it("blocks stale notification saves until explicit reload", async () => {
  const api = mockApi(); api.saveNotification.mockRejectedValue(new AdminApiError("unsafe", 412)); await show(api); const user = userEvent.setup();
  const field = await screen.findByRole("textbox", { name: "Backend notification URL" }); await user.type(field, "https://hooks.example/events");
  await user.click(screen.getByRole("button", { name: "Configure notification" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/changed.*reload/i);
  expect(field).toHaveValue("https://hooks.example/events"); expect(screen.getByRole("button", { name: "Configure notification" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Reload settings" })); await waitFor(() => expect(api.getConfiguration).toHaveBeenCalledTimes(2));
});
it("allows disable even when notification service is unavailable", async () => {
  const configuration = config(); configuration.notification = { configured: true, id: "old", revision: 3, url: "https://hooks.example/old", available: false };
  const api = mockApi(configuration); await show(api); const user = userEvent.setup();
  expect(await screen.findByText(/Notification service is unavailable/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Replace notification" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Disable notification" }));
  expect(api.saveNotification).toHaveBeenCalledWith({ expectedId: "old", expectedRevision: 3, url: null });
});
it("resolves a configured default outside the first page without traversing the catalogue", async () => {
  const configuration = config();
  configuration.profileSettings = { ...configuration.profileSettings, defaultProfileId: "late", defaultProfileRevision: 2 };
  const api = mockApi(configuration);
  api.listProfiles.mockResolvedValue(Array.from({ length: 20 }, (_, i) => ({
    id: `profile-${i}`, name: `Profile ${i}`, enabled: true, revision: 1, version: 1,
  })));
  api.getProfile.mockResolvedValue({ id: "late", name: "Customer default", enabled: true, revision: 2, version: 1 });
  await show(api);
  await screen.findByRole("option", { name: "Customer default · revision 2" });
  expect(screen.getByRole("combobox", { name: "Default profile" })).toHaveValue("late");
  expect(api.listProfiles).toHaveBeenCalledTimes(1);
  expect(api.getProfile).toHaveBeenCalledExactlyOnceWith("late");
});

it.each(["stale", "missing", "disabled"])("requires explicit recovery for a %s default profile", async kind => {
  const configuration = config(); configuration.profileSettings = { ...configuration.profileSettings, defaultProfileId: "profile", defaultProfileRevision: 1 };
  const api = mockApi(configuration); api.listProfiles.mockResolvedValue(kind === "missing" ? [] : [{ id: "profile", name: "Company", enabled: kind !== "disabled", revision: 2, version: 2 }]);
  await show(api); const user = userEvent.setup();
  expect(await screen.findByText(/New links cannot use this default/i)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save setup defaults" })).toBeDisabled();
  if (kind === "stale") { await user.click(screen.getByRole("button", { name: "Choose latest revision" })); } else { await user.selectOptions(screen.getByRole("combobox", { name: "Default profile" }), ""); }
  await user.click(screen.getByRole("button", { name: "Save setup defaults" }));
  expect(api.saveProfileSettings).toHaveBeenCalledWith(expect.objectContaining({ defaultProfileId: kind === "stale" ? "profile" : null, defaultProfileRevision: kind === "stale" ? 2 : null }));
});
it("remounts on API scope change and discards late secret responses", async () => {
  let resolve!: (value: Awaited<ReturnType<AdminApi["saveNotification"]>>) => void; const api = mockApi(); api.saveNotification.mockImplementation(() => new Promise(yes => { resolve = yes; }));
  const view = await show(api); const user = userEvent.setup();
  await user.type(await screen.findByRole("textbox", { name: "Backend notification URL" }), "https://hooks.example/events"); await user.click(screen.getByRole("button", { name: "Configure notification" }));
  const other = mockApi(); view.rerender(<PluginSettingsWorkspace api={other as unknown as AdminApi} />);
  await act(async () => resolve({ notification, secret: "late-secret" }));
  expect(screen.queryByText("late-secret")).not.toBeInTheDocument();
});


it("shows no signing secret for an idempotent save and uses the configured target revision", async () => {
  const configuration = config(); configuration.notification = { configured: true, id: "existing", revision: 7, url: "https://hooks.example/events", available: true };
  const api = mockApi(configuration); api.saveNotification.mockResolvedValue({ notification: configuration.notification, secret: null });
  await show(api); const user = userEvent.setup(); await user.click(await screen.findByRole("button", { name: "Replace notification" }));
  await screen.findByText("Backend notification saved.");
  expect(api.saveNotification).toHaveBeenCalledWith({ expectedId: "existing", expectedRevision: 7, url: "https://hooks.example/events" });
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});
it("erases a revealed signing secret when leaving settings and does not read it back", async () => {
  const api = mockApi(); const view = await show(api); const user = userEvent.setup();
  await user.type(await screen.findByRole("textbox", { name: "Backend notification URL" }), "https://hooks.example/events"); await user.click(screen.getByRole("button", { name: "Configure notification" }));
  expect(await screen.findByText("fresh-only-secret")).toBeInTheDocument(); view.unmount(); await show(api);
  await screen.findByRole("heading", { name: "Deployment summary" }); expect(screen.queryByText("fresh-only-secret")).not.toBeInTheDocument();
});
it("does not invent configuration when the configuration service is missing", async () => {
  const api = mockApi(); api.getConfiguration.mockRejectedValue(new AdminApiError("unsafe-secret-body", 503)); render(<PluginSettingsWorkspace api={api as unknown as AdminApi} />);
  expect(await screen.findByRole("alert")).toHaveTextContent(/Could not load plugin settings/);
  expect(screen.queryByText("unsafe-secret-body")).not.toBeInTheDocument(); expect(screen.queryByRole("heading", { name: "Deployment summary" })).not.toBeInTheDocument();
});

it("keeps optional integrations out of basic settings until Optional realm settings is opened", async () => {
  render(<PluginSettingsWorkspace api={mockApi() as unknown as AdminApi} />);
  await screen.findByRole("combobox", { name: "Default profile" });
  expect(screen.getByRole("textbox", { name: "Backend notification URL" })).not.toBeVisible();
  await userEvent.setup().click(screen.getByText("Optional realm settings"));
  expect(screen.getByRole("textbox", { name: "Backend notification URL" })).toBeVisible();
  expect(screen.getByRole("textbox", { name: "Support URL" })).toBeVisible();
});

it("reveals invalid optional settings when saving basic defaults", async () => {
  const api = mockApi(); await show(api); const user = userEvent.setup();
  const field = screen.getByRole("textbox", { name: "Support URL" });
  await user.clear(field); await user.type(field, "https://app.example/path?unsafe=1");
  await user.click(screen.getByText("Optional realm settings"));
  await user.click(screen.getByRole("button", { name: "Save setup defaults" }));
  expect(field).toBeVisible(); expect(field).toHaveAttribute("aria-invalid", "true");
  expect(api.saveProfileSettings).not.toHaveBeenCalled();
});

it("inherits each blank realm link and sends only local URLs with preserved legacy approvals", async () => {
  const value = config();
  value.profileSettings = { ...value.profileSettings, supportUrl: "https://realm.example/help", returnUrl: null, inheritedSupportUrl: "https://shared.example/help", inheritedReturnUrl: "https://shared.example/app", effectiveCompletionOrigins: ["https://shared.example", "https://realm.example"] };
  const api = mockApi(value); await show(api); const user = userEvent.setup();
  const support = screen.getByRole("textbox", { name: "Support URL" });
  const back = screen.getByRole("textbox", { name: "Return URL" });
  expect(support).toHaveValue("https://realm.example/help"); expect(back).toHaveValue("");
  expect(back).toHaveAttribute("placeholder", "https://shared.example/app");
  expect(back).toHaveAccessibleDescription(/blank inherits.*https:\/\/shared.example\/app/i);
  expect(screen.queryByRole("textbox", { name: /approved websites/i })).not.toBeInTheDocument();
  await user.clear(support); await user.type(back, "https://customer.example/app");
  await user.click(screen.getByRole("button", { name: "Save after-setup links" }));
  expect(api.saveProfileSettings).toHaveBeenCalledWith({ completionOrigins: ["https://app.example"], defaultProfileId: null, defaultProfileRevision: null, supportUrl: null, returnUrl: "https://customer.example/app" });
  expect(support).toHaveAttribute("placeholder", "https://shared.example/help");
  expect(support).toHaveAccessibleDescription(/blank inherits.*https:\/\/shared.example\/help/i);
});
