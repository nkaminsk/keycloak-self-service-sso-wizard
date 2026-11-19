import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AdminApiError, type AdminApi } from "./api";
import { ProfileWorkspace } from "./ProfileWorkspace";
import { blankPolicy } from "./profilePolicy";

afterEach(cleanup);
it("saves and reloads the setup brand and optional welcome copy", async () => {
  let saved = profileView();
  const updateProfile = vi.fn().mockImplementation(async (_id, _name, _enabled, _version, policy) => {
    saved = { ...saved, policy }; return saved;
  });
  const api = {
    listProfiles: vi.fn().mockResolvedValue([saved]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockImplementation(async () => saved), updateProfile,
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  const user = userEvent.setup();
  const editLabel = `Edit ${saved.name}`;
  await user.click(await screen.findByLabelText(editLabel));
  const editor = await screen.findByRole("dialog", { name: editLabel });
  const fields = within(editor);
  fireEvent.change(fields.getByLabelText("Brand name"), { target: { value: "Example app" } });
  fireEvent.change(fields.getByLabelText("Header color"), { target: { value: "#fffefa" } });
  expect(fields.getByLabelText("Accent and button color")).toHaveValue("#006d77");
  fireEvent.change(fields.getByLabelText("Welcome heading (optional)"), { target: { value: "Connect to Example app" } });
  fireEvent.change(fields.getByLabelText("Welcome message (optional)"), { target: { value: "Configure your organization's SSO." } });
  await user.click(fields.getByText("Save profile", { selector: "button" }));
  expect(updateProfile).toHaveBeenCalledWith(saved.id, saved.name, saved.enabled, saved.version,
    expect.objectContaining({ branding: expect.objectContaining({ name: "Example app", headerColor: "#fffefa", accent: "#006D77", welcomeHeading: "Connect to Example app", welcomeText: "Configure your organization's SSO." }) }));
  await waitFor(() => expect(editor).not.toBeInTheDocument());
  await user.click(await screen.findByLabelText(editLabel));
  const reopened = within(await screen.findByRole("dialog", { name: editLabel }));
  expect(reopened.getByLabelText("Brand name")).toHaveValue("Example app");
  expect(reopened.getByLabelText("Header color")).toHaveValue("#fffefa");
  expect(reopened.getByLabelText("Welcome heading (optional)")).toHaveValue("Connect to Example app");
  expect(reopened.getByLabelText("Welcome message (optional)")).toHaveValue("Configure your organization's SSO.");
});
it("shows shared rules read-only from realm management", async () => {
  const shared = { ...profileView(), scope: "INSTANCE" as const };
  const api = {
    profileScope: "REALM", listProfiles: vi.fn().mockResolvedValue([shared]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(shared), updateProfile: vi.fn(),
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  await userEvent.click(await screen.findByRole("button", { name: `View ${shared.name}` }));
  const dialog = await screen.findByRole("dialog", { name: `View ${shared.name}` });
  expect(within(dialog).getByRole("textbox", { name: "Profile name" })).toBeDisabled();
  expect(within(dialog).queryByRole("button", { name: "Save profile" })).not.toBeInTheDocument();
  await userEvent.click(within(dialog).getByText("Close", { selector: "button" }));
  expect(api.updateProfile).not.toHaveBeenCalled();
});

it("identifies an inherited instance default without presenting it as a realm-owned profile", async () => {
  const shared = { ...profileView(), name: "Company SSO", scope: "INSTANCE" as const };
  const api = {
    listProfiles: vi.fn().mockResolvedValue([shared]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null,
      inheritedDefaultProfileId: shared.id, inheritedDefaultProfileName: shared.name, inheritedDefaultProfileRevision: 1 }),
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  expect(await screen.findByText("Inherited default: Company SSO")).toBeInTheDocument();
  expect(screen.getByText("Instance profile")).toBeInTheDocument();
});

it("retires DNS rules only in the explicitly saved profile revision", async () => {
  const loaded = profileView();
  loaded.policy.domains = { verificationRequired: true, routingPublicationAllowed: true };
  const updateProfile = vi.fn().mockResolvedValue(loaded);
  const api = {
    listProfiles: vi.fn().mockResolvedValue([loaded]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(loaded),
    updateProfile,
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: `Edit ${loaded.name}` }));
  await screen.findByText("Retired domain options");
  expect(screen.queryByRole("checkbox", { name: "Require domain verification" })).not.toBeInTheDocument();
  expect(updateProfile).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(updateProfile).toHaveBeenCalledWith(loaded.id, loaded.name, loaded.enabled, loaded.version,
    expect.objectContaining({ domains: { verificationRequired: false, routingPublicationAllowed: false } }));
  expect(loaded.policy.domains).toEqual({ verificationRequired: true, routingPublicationAllowed: true });
});
it("removes retired signing authority only in an explicitly saved new profile revision", async () => {
  const loaded = profileView(); loaded.policy.allowedOidcAuthMethods = ["client_secret_basic", "private_key_jwt"];
  const updateProfile = vi.fn().mockResolvedValue(loaded);
  const api = { listProfiles: vi.fn().mockResolvedValue([loaded]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(loaded), updateProfile } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />); const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: `Edit ${loaded.name}` }));
  expect(screen.queryByRole("checkbox", { name: "Signed token using private key" })).not.toBeInTheDocument();
  await screen.findByText("Retired client authentication");
  expect(updateProfile).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(updateProfile).toHaveBeenCalledWith(loaded.id, loaded.name, loaded.enabled, loaded.version,
    expect.objectContaining({ allowedOidcAuthMethods: ["client_secret_basic"] }));
  expect(loaded.policy.allowedOidcAuthMethods).toEqual(["client_secret_basic", "private_key_jwt"]);
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

it("saves a new profile in a dialog and returns to its saved row", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  let stored: ReturnType<typeof profileView>[] = [];
  const api = {
    listProfiles: vi.fn(async () => stored),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    createProfile: vi.fn(() => pending.promise.then(result => { stored = [result]; return result; })),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  const dialog = screen.getByRole("dialog", { name: "New profile" });
  await user.type(within(dialog).getByRole("textbox", { name: "Profile name" }), "Saved customer rules");
  await user.click(within(dialog).getByRole("button", { name: "Save profile" }));
  expect(dialog).toBeInTheDocument();
  await act(async () => pending.resolve({ ...profileView(), name: "Saved customer rules" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Edit Saved customer rules" })).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent('Profile "Saved customer rules" saved.');
});

it("saves edits through the same dialog action and updates the saved row", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  let stored = profileView();
  const api = {
    listProfiles: vi.fn(async () => [stored]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn(() => pending.promise.then(result => (stored = result))),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  const dialog = screen.getByRole("dialog", { name: "Edit Old" });
  const name = within(dialog).getByRole("textbox", { name: "Profile name" });
  await user.clear(name); await user.type(name, "Updated rules");
  await user.click(within(dialog).getByRole("button", { name: "Save profile" }));
  await act(async () => pending.resolve({ ...profileView(), name: "Updated rules", version: 2, revision: 2 }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Edit Updated rules" })).toBeInTheDocument();
  expect(api.updateProfile).toHaveBeenCalledWith("old", "Updated rules", true, 1, expect.objectContaining({ schemaVersion: 1 }));
});

it("keeps saved profiles available when an owner starts a draft before discovery finishes", async () => {
  const discovery = deferred<ReturnType<typeof profileView>[]>();
  const api = {
    listProfiles: vi.fn().mockReturnValue(discovery.promise),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Unsaved draft");
  await act(async () => discovery.resolve([profileView()]));
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Unsaved draft");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("button", { name: "Edit Old" })).toBeInTheDocument();
});

it("shows saved profiles as named rows with an explicit Edit action", async () => {
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  const library = await screen.findByRole("table", { name: "Saved setup profiles" });
  const row = within(library).getByRole("row", { name: /Old/ });
  expect(within(row).getByRole("button", { name: "Edit Old" })).toHaveTextContent("Edit");
  await user.click(within(row).getByRole("button", { name: "Edit Old" }));
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Old");
});

it("keeps the published profile visible when refreshing its list fails after a successful save", async () => {
  const api = {
    listProfiles: vi.fn().mockResolvedValueOnce([profileView()]).mockRejectedValueOnce(new Error("list unavailable")),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn(async (_id, name, enabled, _version, policy) => ({ ...profileView(), name, enabled, policy, version: 2, revision: 2 })),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.clear(screen.getByRole("textbox", { name: "Profile name" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Saved name");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  await screen.findByText(/Profile "Saved name" saved/);
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load profiles.");
  expect(screen.getByRole("button", { name: "Edit Saved name" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Edit Old" })).not.toBeInTheDocument();
});

it("warns that publishing the configured default leaves its old revision pinned", async () => {
  let stored = profileView();
  const api = {
    listProfiles: vi.fn(async () => [stored]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: "old", defaultProfileRevision: 1 }),
    getProfile: vi.fn(async () => structuredClone(stored)),
    updateProfile: vi.fn(async () => (stored = { ...stored, version: 2, revision: 2 })),
    saveProfileSettings: vi.fn(),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await screen.findByText("Default: Old");
  await user.click(screen.getByRole("button", { name: "Edit Old" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  const warning = await screen.findByRole("alert");
  expect(warning).toHaveTextContent(/new links cannot use.*Realm settings/i);
  expect(screen.getByText("Default: Old")).toBeInTheDocument();
  expect(api.saveProfileSettings).not.toHaveBeenCalled();
});

it("hides old API profiles immediately and ignores its pending save after an API switch", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  const discovery = deferred<ReturnType<typeof profileView>[]>();
  const next = { ...profileView(), id: "next", name: "Next realm profile" };
  const oldApi = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const nextApi = {
    listProfiles: vi.fn().mockReturnValue(discovery.promise),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  const view = render(<ProfileWorkspace api={oldApi} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  view.rerender(<ProfileWorkspace api={nextApi} />);
  expect(screen.queryByRole("button", { name: "Edit Old" })).not.toBeInTheDocument();
  expect(screen.queryByRole("textbox", { name: "Profile name" })).not.toBeInTheDocument();
  await act(async () => discovery.resolve([next]));
  await act(async () => pending.resolve({ ...profileView(), name: "Old realm saved", version: 2, revision: 2 }));
  expect(screen.getByRole("button", { name: "Edit Next realm profile" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Edit Old realm saved" })).not.toBeInTheDocument();
  expect(oldApi.listProfiles).toHaveBeenCalledTimes(1);
});

it("does not refresh profiles when a publication completes after unmount", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  const view = render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  view.unmount();
  await act(async () => pending.resolve({ ...profileView(), version: 2, revision: 2 }));
  expect(api.listProfiles).toHaveBeenCalledTimes(1);
});

it.each(["success", "failure"])("keeps a new logo upload busy when an older upload ends with %s", async outcome => {
  type Asset = Awaited<ReturnType<AdminApi["uploadBrandAsset"]>>;
  const old = deferred<Asset>();
  const current = deferred<Asset>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    uploadBrandAsset: vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.upload(screen.getByLabelText(/Logo image/), new File(["old image"], "old.png", { type: "image/png" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: "New profile" }));
  expect(screen.getByRole("button", { name: "Save profile" })).toBeEnabled();
  await user.upload(screen.getByLabelText(/Logo image/), new File(["new image"], "new.png", { type: "image/png" }));
  await act(async () => {
    if (outcome === "success") old.resolve({ id: "old-logo", mimeType: "image/png", width: 1, height: 1, hash: "old" });
    else old.reject(new Error("old upload failed"));
  });
  expect(screen.getByRole("button", { name: "Save profile" })).toBeDisabled();
  expect(screen.queryByText(/Uploaded logo selected/)).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await act(async () => current.resolve({ id: "new-logo", mimeType: "image/png", width: 1, height: 1, hash: "new" }));
  expect(screen.getByText(/Uploaded logo selected/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save profile" })).toBeEnabled();
});

it("does not apply a previous profile's logo to another selected profile", async () => {
  const pending = deferred<Awaited<ReturnType<AdminApi["uploadBrandAsset"]>>>();
  const other = { ...profileView(), id: "other", name: "Other" };
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView(), other]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn(async (id: string) => id === "old" ? profileView() : other),
    uploadBrandAsset: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.upload(screen.getByLabelText(/Logo image/), new File(["image"], "logo.png", { type: "image/png" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: "Edit Other" }));
  await act(async () => pending.resolve({ id: "old-logo", mimeType: "image/png", width: 1, height: 1, hash: "old" }));
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Other");
  expect(screen.queryByText(/Uploaded logo selected/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Logo uploaded/)).not.toBeInTheDocument();
});

it("searches disabled profiles for editing without draining pages", async () => {
  const profiles = Array.from({ length: 205 }, (_, index) => ({ id: `profile-${index}`, name: `Profile ${index}`, enabled: index !== 204, version: 1, revision: 1 }));
  const api = {
    listProfiles: vi.fn(async (_organizationId: string | undefined, _includeDisabled: boolean, first = 0, max = 20, search = "") => profiles.filter(row => row.name.includes(search)).slice(first, first + max)),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue({ ...profileView(), ...profiles[204] }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await screen.findByRole("button", { name: "Edit Profile 0" });
  expect(api.listProfiles).toHaveBeenCalledTimes(1);
  await user.type(screen.getByRole("searchbox", { name: "Search saved profiles" }), "Profile 204");
  await user.click(await screen.findByRole("button", { name: "Edit Profile 204" }));
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Profile 204");
  expect(screen.getByRole("checkbox", { name: "Enabled for new links" })).not.toBeChecked();
  expect(api.listProfiles).toHaveBeenLastCalledWith(undefined, true, 0, 20, "Profile 204", undefined);
});

it("keeps a new unsaved profile when an older edit request resolves", async () => {
  const old = deferred<ReturnType<typeof profileView>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([{ id: "old", name: "Old", enabled: true, version: 1, revision: 1 }]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }),
    getProfile: vi.fn().mockReturnValue(old.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Fresh draft");
  await act(async () => old.resolve(profileView()));
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Fresh draft");
  expect(screen.getByRole("heading", { name: "New profile" })).toBeInTheDocument();
});

it("blocks closing and editing while saving a profile", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  const dialog = screen.getByRole("dialog", { name: "Edit Old" });
  await user.click(within(dialog).getByRole("button", { name: "Save profile" }));
  expect(within(dialog).getByRole("textbox", { name: "Profile name" })).toBeDisabled();
  expect(within(dialog).getByRole("checkbox", { name: "OIDC" })).toBeDisabled();
  expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled();
  expect(screen.queryByRole("button", { name: "New profile" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Edit Old" })).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Close" }));
  await user.keyboard("{Escape}");
  expect(dialog).toBeInTheDocument();
  await act(async () => pending.resolve({ ...profileView(), version: 2, revision: 2 }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it.each(["new", "edit"])("cancels a %s profile dialog without persisting its fields", async mode => {
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    createProfile: vi.fn(), updateProfile: vi.fn(),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: mode === "new" ? "New profile" : "Edit Old" }));
  const field = screen.getByRole("textbox", { name: "Profile name" });
  await user.clear(field); await user.type(field, "Unsaved changes");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Edit Old" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Edit Unsaved changes" })).not.toBeInTheDocument();
  expect(api.createProfile).not.toHaveBeenCalled();
  expect(api.updateProfile).not.toHaveBeenCalled();
});

it("keeps the new profile dialog and entered values open after a failed save", async () => {
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    createProfile: vi.fn().mockRejectedValue(new Error("unavailable")),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Retained draft");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  const dialog = screen.getByRole("dialog", { name: "New profile" });
  expect(await within(dialog).findByRole("alert")).toHaveTextContent(/could not.*profile/i);
  expect(within(dialog).getByRole("textbox", { name: "Profile name" })).toHaveValue("Retained draft");
  expect(within(dialog).getByRole("button", { name: "Save profile" })).toBeEnabled();
});

it("closes a loading edit dialog without reopening it when its fetch completes", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  expect(screen.getByRole("dialog")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await act(async () => pending.resolve(profileView()));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("ends the loading indicator and keeps a failed profile dialog cancelable", async () => {
  const pending = deferred<ReturnType<typeof profileView>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockReturnValue(pending.promise),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  const dialog = screen.getByRole("dialog", { name: "Edit profile" });
  expect(within(dialog).getByLabelText("Loading profile")).toBeInTheDocument();
  await act(async () => pending.reject(new Error("unavailable")));
  expect(within(dialog).getByRole("alert")).toHaveTextContent("Could not open profile.");
  expect(within(dialog).getByRole("button", { name: "Save profile" })).toBeDisabled();
  expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeEnabled();
  expect(within(dialog).queryByLabelText("Loading profile")).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("publishes an edited profile with its version and structured policy", async () => {
  const saved = { id: "profile-a", name: "Old", enabled: true, version: 4, revision: 2, policy: blankPolicy(), policyHash: "hash" };
  const updateProfile = vi.fn().mockResolvedValue({ ...saved, version: 5, revision: 3 });
  const api = {
    listProfiles: vi.fn().mockResolvedValue([{ id: saved.id, name: saved.name, enabled: true, version: 4, revision: 2 }]),
    getProfile: vi.fn().mockResolvedValue(saved),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }),
    updateProfile,
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.clear(screen.getByRole("textbox", { name: "Profile name" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "New");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(updateProfile).toHaveBeenCalledWith("profile-a", "New", true, 4, expect.objectContaining({ schemaVersion: 1 }));
});

it("keeps a stale profile draft visible and explains the conflict", async () => {
  const saved = { id: "profile-a", name: "Old", enabled: true, version: 4, revision: 2, policy: blankPolicy(), policyHash: "hash" };
  const api = {
    listProfiles: vi.fn().mockResolvedValue([{ id: saved.id, name: saved.name, enabled: true, version: 4, revision: 2 }]),
    getProfile: vi.fn().mockResolvedValue(saved),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }),
    updateProfile: vi.fn().mockRejectedValue(new AdminApiError("stale_profile", 412)),
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/changed.*refresh/i);
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveValue("Old");
});

it("publishes explicit maintenance capabilities with mandatory two-test assurance", async () => {
  const createProfile = vi.fn().mockImplementation(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }),
    createProfile,
  } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Maintenance");
  await user.click(screen.getByRole("checkbox", { name: "Edit endpoints" }));
  expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeChecked();
  expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).toHaveBeenCalledWith("Maintenance", expect.objectContaining({ maintenanceCapabilities: ["ENDPOINTS"], requireTwoSuccessfulTests: true }));
});


it("publishes SSO-only policy and offers dismissible help without submitting", async () => {
  const createProfile = vi.fn().mockImplementation(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  const help = screen.getByRole("button", { name: "About saved profile versions" });
  expect(help).toHaveAttribute("type", "button");
  await user.hover(help);
  expect(screen.getByRole("tooltip")).toHaveTextContent(/Existing links/);
  await user.unhover(help);
  expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  help.focus();
  expect(await screen.findByRole("tooltip")).toBeInTheDocument();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  await user.click(help);
  expect(screen.getByRole("tooltip")).toBeInTheDocument();
  await user.click(help);
  expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  expect(createProfile).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "New profile" }));
  expect(screen.queryByRole("checkbox", { name: /Google Workspace/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("checkbox", { name: /provisioning/i })).not.toBeInTheDocument();
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Scoped");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile.mock.calls[0][1]).not.toHaveProperty("directorySync");
  expect(createProfile.mock.calls[0][1]).not.toHaveProperty("provisioning");
});


it("names profile revision help for keyboard and touch discovery", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }) } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />);
  expect(screen.getByRole("button", { name: "About saved profile versions" })).toHaveAttribute("type", "button");
});


it("shows actionable profile errors, validates labels, and clears corrected fields", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.click(screen.getAllByText("Rule ID and recipient label")[0]);
  const label = screen.getAllByRole("textbox", { name: "Recipient label" })[0]; await user.clear(label);
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(api.createProfile).not.toHaveBeenCalled(); expect(label).toHaveAttribute("aria-invalid", "true");
  expect(screen.getByRole("dialog", { name: "New profile" })).toBeInTheDocument();
  expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveAttribute("aria-invalid", "true");
  await user.type(label, "Email"); expect(label).not.toHaveAttribute("aria-invalid", "true");
});
it("keeps profile saving separate from Realm settings", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], defaultProfileId: null, defaultProfileRevision: null }) } as unknown as AdminApi;
  render(<ProfileWorkspace api={api} />); await act(async () => undefined);
  expect(screen.queryByRole("textbox", { name: "Approved completion origins" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save realm settings" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "New profile" })).toBeInTheDocument();
});

it("allows removing every extra mapping, adding one again, and saving without extra mappings", async () => {
  const createProfile = vi.fn(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "No extra fields");
  for (const label of ["Email", "First name", "Last name"]) {
    await user.click(screen.getByRole("button", { name: `Remove ${label} mapping` }));
  }
  expect(screen.queryByRole("textbox", { name: "User attribute target" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Add mapping" }));
  expect(screen.getByRole("textbox", { name: "User attribute target" })).toHaveValue("custom1");
  await user.click(screen.getByRole("button", { name: "Remove Custom attribute mapping" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).toHaveBeenCalledWith("No extra fields", expect.objectContaining({ mappings: [] }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("retains an empty lifetime draft and accepts a corrected fractional day", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile: vi.fn().mockResolvedValue({ ...profileView(), name: "Acme" }) } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Acme");
  const field = screen.getByRole("spinbutton", { name: "Default link lifetime (days)" });
  await user.clear(field); expect(field).toHaveValue(null);
  await user.click(screen.getByRole("button", { name: "Save profile" })); expect(api.createProfile).not.toHaveBeenCalled();
  await user.type(field, "0.5"); expect(field).toHaveValue(0.5);
  await user.click(screen.getByRole("button", { name: "Save profile" })); expect(api.createProfile).toHaveBeenCalledWith("Acme", expect.objectContaining({ defaultTtlSeconds: 43200 }));
});
it("keeps inactive sources in closed disclosures while preserving SAML friendly-name semantics", async () => {
  const policy = blankPolicy(); policy.allowedProtocols = ["saml"]; policy.allowedProviderIds = ["generic-saml"];
  policy.mappings[0].defaultSourceByProtocol.saml = { kind: "SAML_ATTRIBUTE_FRIENDLY_NAME", name: "Email address" };
  const api = { listProfiles: vi.fn().mockResolvedValue([{ id: "old", name: "Old", revision: 1 }]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), getProfile: vi.fn().mockResolvedValue({ ...profileView(), policy }) } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />); await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  screen.getAllByRole("textbox", { name: "OIDC claim" }).forEach(field => expect(field).not.toBeVisible());
  expect(screen.getAllByRole("combobox", { name: "SAML source uses" })[0]).toHaveValue("SAML_ATTRIBUTE_FRIENDLY_NAME");
});

it("explains server image validation failures at the upload field", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), uploadBrandAsset: vi.fn().mockRejectedValue(new Error("invalid image")) } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />); await user.click(screen.getByRole("button", { name: "New profile" }));
  const field = screen.getByLabelText(/Logo image/); await user.upload(field, new File(["not an image"], "logo.png", { type: "image/png" }));
  expect(await screen.findByText(/Upload failed.*static PNG or JPEG.*2048/)).toBeInTheDocument(); expect(field).toHaveAttribute("aria-invalid", "true");
});


it.each(["saml", "oidc"] as const)("keeps invalid %s sources reachable after disabling their protocol and publishes the correction", async protocol => {
  const createProfile = vi.fn(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" })); await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Correction");
  const source = screen.getAllByRole("textbox", { name: protocol === "saml" ? "SAML attribute" : "OIDC claim" })[0];
  await user.clear(source); await user.type(source, "<invalid>");
  await user.click(screen.getByRole("checkbox", { name: protocol.toUpperCase() }));
  await user.click(screen.getByRole("button", { name: "Save profile" })); expect(createProfile).not.toHaveBeenCalled();
  await user.click(screen.getByRole("link", { name: new RegExp(`${protocol.toUpperCase()} source must contain`) }));
  const correction = document.getElementById(`mapping-0-${protocol}`)!;
  expect(correction).toBeVisible(); expect(correction).toHaveFocus(); expect(correction).toHaveValue("<invalid>"); expect(correction).toHaveAccessibleDescription(/without markup/);
  await user.clear(correction); expect(correction).toBeVisible();
  await user.paste("https://claims.example/corrected"); expect(correction).toHaveValue("https://claims.example/corrected");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).toHaveBeenCalledWith("Correction", expect.objectContaining({ allowedProtocols: [protocol === "saml" ? "oidc" : "saml"] }));
  expect(createProfile.mock.calls[0][1].mappings[0].defaultSourceByProtocol[protocol]).toEqual({ kind: protocol === "saml" ? "SAML_ATTRIBUTE_NAME" : "OIDC_CLAIM", name: "https://claims.example/corrected" });
});

it("lets owners correct a retained SAML friendly-name source for username while SAML is disabled", async () => {
  const createProfile = vi.fn(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />); await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Username");
  await user.selectOptions(screen.getAllByRole("combobox", { name: "SAML source uses" })[0], "SAML_ATTRIBUTE_FRIENDLY_NAME");
  await user.click(screen.getByRole("checkbox", { name: "SAML" }));
  const target = screen.getAllByRole("textbox", { name: "User attribute target" })[0]; await user.clear(target); await user.type(target, "username");
  await user.click(screen.getByRole("button", { name: "Save profile" })); expect(createProfile).not.toHaveBeenCalled();
  await user.click(screen.getByRole("link", { name: "Username requires the SAML attribute name, not a friendly name." }));
  expect(document.getElementById("mapping-0-saml")).toHaveFocus(); expect(document.getElementById("mapping-0-saml")).toHaveValue("email");
  await user.selectOptions(document.getElementById("mapping-0-saml")!.closest("details")!.querySelector("select")!, "SAML_ATTRIBUTE_NAME");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile.mock.calls[0][1].mappings[0]).toMatchObject({ target: "username", defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME", name: "email" } } });
});

it("can omit a malformed stored source for a disabled protocol while retaining other valid sources", async () => {
  const createProfile = vi.fn(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />); await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Omit source");
  const source = screen.getAllByRole("textbox", { name: "SAML attribute" })[0]; await user.clear(source); await user.type(source, "<invalid>");
  await user.click(screen.getByRole("checkbox", { name: "SAML" })); await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).not.toHaveBeenCalled(); await user.click(screen.getByRole("link", { name: /SAML source must contain/ }));
  await user.clear(document.getElementById("mapping-0-saml")!); await user.click(screen.getByRole("button", { name: "Save profile" }));
  const published = createProfile.mock.calls[0][1]; expect(published.mappings[0].defaultSourceByProtocol).toEqual({ oidc: { kind: "OIDC_CLAIM", name: "email" } });
  expect(published.mappings[1].defaultSourceByProtocol).toEqual(blankPolicy().mappings[1].defaultSourceByProtocol);
});

it("generates unique mapping IDs and targets after a custom mapping is removed", async () => {
  const createProfile = vi.fn().mockResolvedValue(profileView());
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Customer rules");
  await user.click(screen.getByRole("button", { name: "Add mapping" }));
  await user.click(screen.getByRole("button", { name: "Add mapping" }));
  await user.click(screen.getAllByRole("button", { name: "Remove Custom attribute mapping" })[0]);
  await user.click(screen.getByRole("button", { name: "Add mapping" }));
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).toHaveBeenCalledOnce();
  const rules = createProfile.mock.calls[0][1].mappings;
  expect(new Set(rules.map((rule: { id: string }) => rule.id)).size).toBe(rules.length);
  expect(new Set(rules.map((rule: { target: string }) => rule.target)).size).toBe(rules.length);
});

function profileView() { return { id: "old", name: "Old", enabled: true, version: 1, revision: 1, policy: blankPolicy(), policyHash: "hash" }; }

it("shows inherited destinations without storing them in a new profile and accepts derived default hosts", async () => {
  const createProfile = vi.fn(async (name, policy) => ({ ...profileView(), name, policy }));
  const api = { listProfiles: vi.fn().mockResolvedValue([]), getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [], supportUrl: null, returnUrl: "https://realm.example/app", inheritedSupportUrl: "https://shared.example/help", inheritedReturnUrl: "https://shared.example/app", effectiveCompletionOrigins: ["https://shared.example", "https://realm.example"] }), createProfile } as unknown as AdminApi;
  const user = userEvent.setup(); render(<ProfileWorkspace api={api} />);
  await user.click(screen.getByRole("button", { name: "New profile" }));
  await user.type(screen.getByRole("textbox", { name: "Profile name" }), "Inherited links");
  const support = screen.getByRole("textbox", { name: "Support URL" }); const back = screen.getByRole("textbox", { name: "Return URL" });
  await waitFor(() => expect(support).toHaveAttribute("placeholder", "https://shared.example/help"));
  expect(back).toHaveAttribute("placeholder", "https://realm.example/app");
  expect(support).toHaveAccessibleDescription(/blank inherits/i);
  await user.type(back, "https://unconfigured.example/app");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(back).toHaveAttribute("aria-invalid", "true"); expect(createProfile).not.toHaveBeenCalled();
  await user.clear(back); await user.type(back, "https://realm.example/other");
  await user.click(screen.getByRole("button", { name: "Save profile" }));
  expect(createProfile).toHaveBeenCalledWith("Inherited links", expect.objectContaining({ completion: { supportUrl: null, returnUrl: "https://realm.example/other" } }));
});

it("saves an optional introduction shown to recipients before setup", async () => {
  const api = {
    listProfiles: vi.fn(async () => [profileView()]),
    getProfileSettings: vi.fn().mockResolvedValue({ completionOrigins: [] }),
    getProfile: vi.fn().mockResolvedValue(profileView()),
    updateProfile: vi.fn(async () => ({ ...profileView(), version: 2, revision: 2 })),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<ProfileWorkspace api={api} />);
  await user.click(await screen.findByRole("button", { name: "Edit Old" }));
  const dialog = screen.getByRole("dialog", { name: "Edit Old" });
  const intro = within(dialog).getByRole("textbox", { name: "Introduction (optional)" });
  await user.type(intro, "Welcome to Acme SSO.");
  expect(within(dialog).getByText("20 / 2000 characters")).toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Save profile" }));
  await waitFor(() => expect(api.updateProfile).toHaveBeenCalled());
  const policy = vi.mocked(api.updateProfile).mock.calls[0][4] as { branding: Record<string, unknown> };
  expect(policy.branding.introduction).toBe("Welcome to Acme SSO.");
});
