import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { InstanceProfileSettings } from "./InstanceProfileSettings";
import type { AdminApi } from "./api";

afterEach(cleanup);
function apiFor(disabledDefault = false) {
  return {
    listProfiles: vi.fn().mockResolvedValue([{ id: "shared", name: "Company SSO", scope: "INSTANCE", revision: 2, enabled: !disabledDefault }]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: ["https://legacy.example"], supportUrl: null, returnUrl: null, inheritedSupportUrl: null, inheritedReturnUrl: null, defaultProfileId: disabledDefault ? "shared" : null, defaultProfileRevision: disabledDefault ? 2 : null, effectiveCompletionOrigins: [] }),
    saveProfileSettings: vi.fn().mockResolvedValue(undefined),
  } as unknown as AdminApi;
}
it("saves full reusable links while preserving invisible legacy approvals", async () => {
  const api = apiFor(); const user = userEvent.setup();
  render(<InstanceProfileSettings api={api} />);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Instance default profile" }), "shared");
  await user.click(screen.getByText("After-setup links"));
  await user.type(screen.getByRole("textbox", { name: "Support URL" }), "https://support.example.com/help");
  await user.type(screen.getByRole("textbox", { name: "Return URL" }), "https://app.example.com/settings/sso");
  expect(screen.queryByRole("textbox", { name: /approved websites/i })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Save instance settings" }));
  expect(api.saveProfileSettings).toHaveBeenCalledWith({ completionOrigins: ["https://legacy.example"], defaultProfileId: "shared", defaultProfileRevision: 2, supportUrl: "https://support.example.com/help", returnUrl: "https://app.example.com/settings/sso" });
  expect(await screen.findByRole("status")).toHaveTextContent("Instance settings saved");
});
it.each(["http://app.example/help", "https://app.example/help?x=1", "https://user@app.example/help", "https://app.example/a/../b"])("blocks invalid instance URL %s", async value => {
  const api = apiFor(); const user = userEvent.setup(); render(<InstanceProfileSettings api={api} />);
  await user.click(await screen.findByText("After-setup links"));
  const field = screen.getByRole("textbox", { name: "Support URL" });
  await user.type(field, value); await user.click(screen.getByRole("button", { name: "Save instance settings" }));
  expect(field).toHaveAttribute("aria-invalid", "true"); expect(api.saveProfileSettings).not.toHaveBeenCalled();
});
it("requires an explicit choice when the configured instance default is disabled", async () => {
  const api = apiFor(true); const user = userEvent.setup();
  render(<InstanceProfileSettings api={api} />);
  const choice = await screen.findByRole("combobox", { name: "Instance default profile" });
  expect(screen.getByRole("button", { name: "Save instance settings" })).toBeDisabled();
  await user.selectOptions(choice, "");
  await user.click(screen.getByRole("button", { name: "Save instance settings" }));
  expect(api.saveProfileSettings).toHaveBeenCalledWith({ completionOrigins: ["https://legacy.example"], supportUrl: null, returnUrl: null, defaultProfileId: null, defaultProfileRevision: null });
});
