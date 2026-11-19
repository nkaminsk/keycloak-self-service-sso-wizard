import "@testing-library/jest-dom/vitest";

import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AdminApi } from "./api";
import { CreateLinkModal } from "./CreateLinkModal";
import { blankPolicy } from "./profilePolicy";
import type { MaintenanceCapability, MappingRule, TargetInspection } from "./types";

afterEach(cleanup);

it("selects several organizations directly from the realm-level create menu", async () => {
  const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
  const user = userEvent.setup();
  render(
    <CreateLinkModal
      api={api}
      allowRealmWide
      organizations={[
        { id: "a", name: "Acme", domains: [] },
        { id: "b", name: "Beta", domains: [] },
      ]}
      onCreated={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  expect(
    screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" }),
  ).toBeChecked();
  await user.click(screen.getByRole("checkbox", { name: "Acme" }));
  await user.click(screen.getByRole("checkbox", { name: "Beta" }));
  expect(
    screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" }),
  ).not.toBeChecked();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(
    expect.objectContaining({ organizationIds: ["a", "b"] }),
  );
  expect(vi.mocked(api.createLink).mock.calls[0][0]).not.toHaveProperty("organizationId");
});

it.each([false, true])(
  "keeps the bound shared connection selected for an all-org issuer (realm owner %s)",
  async (allowRealmWide) => {
    const target = {
      id: "target",
      alias: "Shared SSO",
      providerType: "oidc",
        organizationIds: ["a", "b"],
      updateAllowed: true,
    };
    const api = {
      getTarget: vi.fn().mockResolvedValue(target), listRotationTargets: vi.fn(),
      createLink: vi.fn().mockResolvedValue({ id: "issued" }),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(
      <CreateLinkModal
        connection={target}
        api={api}
        allowRealmWide={allowRealmWide}
        organizations={[
          { id: "a", name: "Acme", domains: [] },
          { id: "b", name: "Beta", domains: [] },
        ]}
        onCreated={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    await waitFor(() =>
      expect(screen.getByRole("combobox", { name: "Existing connection" })).toHaveValue("target"),
    );
    expect(screen.getByRole("region", { name: "Connection organizations" })).toHaveTextContent(
      "Acme",
    );
    expect(screen.getByRole("region", { name: "Connection organizations" })).toHaveTextContent(
      "Beta",
    );
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(
      expect.objectContaining({
        purpose: "ROTATE_CREDENTIALS",
        targetIdentityProviderId: "target",
      }),
    );
    expect(api.getTarget).toHaveBeenCalledWith("target", "a");
    expect(api.listRotationTargets).not.toHaveBeenCalled();
    expect(vi.mocked(api.createLink).mock.calls[0][0]).not.toHaveProperty("organizationIds");
  },
);

it("discovers shared-create profiles through the delegated primary organization", async () => {
  const rules = { profileId: "saved", profileRevision: 3, policyHash: "hash", ttlSeconds: 604800, policy: blankPolicy() };
  const api = {
    listProfiles: vi.fn(async (organizationId?: string) => {
      if (!organizationId) throw new Error("Realm-wide profile discovery is forbidden");
      return [{ id: "saved", name: "Shared rules", enabled: true, revision: 3 }];
    }),
    previewProfile: vi.fn().mockResolvedValue(rules),
    createLink: vi.fn().mockResolvedValue({ id: "issued" }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal api={api} organizations={[{ id: "a", name: "Acme", domains: [] }, { id: "b", name: "Beta", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "saved");
  await screen.findByRole("heading", { name: /Identity provider setup.*revision 3/ });
  await user.click(screen.getByRole("checkbox", { name: "Beta" }));
  await waitFor(() => expect(api.previewProfile).toHaveBeenLastCalledWith("saved", expect.objectContaining({ organizationIds: ["a", "b"] })));
  expect(vi.mocked(api.listProfiles).mock.calls.every(([organizationId]) => organizationId === "a")).toBe(true);
  expect(screen.getByRole("combobox", { name: "Setup profile" })).toHaveValue("saved");
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ profileId: "saved", organizationIds: ["a", "b"] }));
});

it("previews every chosen organization and waits for fresh rules before issuing one shared connection", async () => {
  const rules = { profileId: null, profileRevision: 0, policyHash: "hash", ttlSeconds: 604800, policy: blankPolicy() };
  const shared = deferred<typeof rules>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    previewDefaultProfile: vi.fn().mockImplementation(request => request.organizationIds ? shared.promise : Promise.resolve(rules)),
    createLink: vi.fn().mockResolvedValue({ id: "issued" }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal api={api} organizations={[{ id: "a", name: "Acme", domains: [] }, { id: "b", name: "Beta", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("option", { name: "Standard rules (no profile)" });
  await user.click(screen.getByRole("checkbox", { name: "Beta" }));
  await waitFor(() => expect(api.previewDefaultProfile).toHaveBeenLastCalledWith(expect.objectContaining({ organizationIds: ["a", "b"] })));
  expect(screen.getByRole("button", { name: "Create" })).toBeDisabled();
  expect(api.createLink).not.toHaveBeenCalled();
  await act(async () => shared.resolve(rules));
  expect(screen.getByRole("button", { name: "Create" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ organizationIds: ["a", "b"] }));
  expect(vi.mocked(api.createLink).mock.calls[0][0]).not.toHaveProperty("organizationId");
});

it("clears extra organizations for realm scope and restores the single-organization request", async () => {
  const api = { createLink: vi.fn().mockResolvedValue({ id: "issued" }) } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal api={api} initialScope="a" allowRealmWide organizations={[{ id: "a", name: "Acme", domains: [] }, { id: "b", name: "Beta", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.click(screen.getByRole("checkbox", { name: "Beta" }));
  await user.click(screen.getByRole("checkbox", { name: "Realm Connection (no orgs)" }));
  expect(screen.getByRole("checkbox", { name: "Beta" })).not.toBeChecked();
  await user.click(screen.getByRole("checkbox", { name: "Acme" }));
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ organizationId: "a" }));
  expect(vi.mocked(api.createLink).mock.calls[0][0]).not.toHaveProperty("organizationIds");
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((complete) => {
    resolve = complete;
  });
  return { promise, resolve };
}

it("keeps a selected profile and its rules visible when returning from update mode, but revalidates before issuing", async () => {
  const rules = {
    profileId: "saved",
    profileRevision: 3,
    policyHash: "hash",
    ttlSeconds: 604800,
    policy: { ...blankPolicy(), branding: { ...blankPolicy().branding, name: "Saved rules" } },
  };
  const pending = deferred<typeof rules>();
  const api = {
    listProfiles: vi
      .fn()
      .mockResolvedValue([{ id: "saved", name: "Saved rules", enabled: true, revision: 3 }]),
    previewProfile: vi.fn().mockResolvedValue(rules),
    listRotationTargets: vi.fn().mockResolvedValue([]),
    createLink: vi.fn().mockResolvedValue({ id: "issued" }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(
    <CreateLinkModal
      api={api}
      organizations={[{ id: "org", name: "Org", domains: [] }]}
      onCreated={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "saved");
  await screen.findByRole("heading", { name: /Saved rules.*revision 3/ });
  await user.click(screen.getByRole("radio", { name: "Update an existing connection" }));
  vi.mocked(api.previewProfile).mockReturnValue(pending.promise);
  await user.click(screen.getByRole("radio", { name: "Set up a new connection" }));
  expect(screen.getByRole("combobox", { name: "Setup profile" })).toHaveValue("saved");
  expect(screen.getByRole("heading", { name: /Saved rules.*revision 3/ })).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).not.toHaveBeenCalled();
  await act(async () => pending.resolve(rules));
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(
    expect.objectContaining({
      profileId: "saved",
      profileRevision: 3,
    }),
  );
});

it("retains default rules during refresh without reusing another scope's rules or late responses", async () => {
  const rules = (name: string) => ({
    profileId: null,
    profileRevision: 0,
    policyHash: "hash",
    ttlSeconds: 604800,
    policy: { ...blankPolicy(), branding: { ...blankPolicy().branding, name } },
  });
  const refresh = deferred<ReturnType<typeof rules>>();
  const otherScope = deferred<ReturnType<typeof rules>>();
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    previewDefaultProfile: vi.fn().mockResolvedValue(rules("First organization")),
    createLink: vi.fn().mockResolvedValue({ id: "issued" }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(
    <CreateLinkModal
      api={api}
      organizations={[
        { id: "first", name: "First", domains: [] },
        { id: "second", name: "Second", domains: [] },
      ]}
      onCreated={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  await screen.findByRole("heading", { name: /First organization.*standard rules/ });
  vi.mocked(api.previewDefaultProfile).mockImplementation((request) =>
    request.organizationId === "second" ? otherScope.promise : refresh.promise,
  );
  await user.click(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" }));
  expect(
    screen.getByRole("heading", { name: /First organization.*standard rules/ }),
  ).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).not.toHaveBeenCalled();
  await user.click(screen.getByRole("checkbox", { name: "First" }));
  await user.click(screen.getByRole("checkbox", { name: "Second" }));
  expect(screen.queryByRole("heading", { name: /First organization/ })).not.toBeInTheDocument();
  await act(async () => refresh.resolve(rules("Late first organization")));
  expect(screen.queryByRole("heading", { name: /first organization/i })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).not.toHaveBeenCalled();
  await act(async () => otherScope.resolve(rules("Second organization")));
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(
    expect.objectContaining({ organizationId: "second" }),
  );
});

it("keeps the same existing-connection picker while its scoped targets load", async () => {
  const pending = deferred<Awaited<ReturnType<AdminApi["listRotationTargets"]>>>();
  const api = {
    listRotationTargets: vi.fn().mockReturnValue(pending.promise),
    createLink: vi.fn(),
  } as unknown as AdminApi;
  render(
    <CreateLinkModal
      mode="update"
      api={api}
      organizations={[{ id: "org", name: "Org", domains: [] }]}
      onCreated={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  const picker = screen.getByRole("combobox", { name: "Existing connection" });
  expect(picker).toBeDisabled();
  await act(async () =>
    pending.resolve([{ id: "target", alias: "SSO", providerType: "oidc", organizationId: "org" }]),
  );
  expect(screen.getByRole("combobox", { name: "Existing connection" })).toBe(picker);
  expect(picker).toBeEnabled();
  expect(picker).toHaveValue("");
});

describe("create setup link dialog", () => {
  it.each([false, true])("searches a bounded profile page for issuance with realm-wide scope %s", async allowRealmWide => {
    const profiles = Array.from({ length: 205 }, (_, index) => ({ id: `profile-${index}`, name: `Profile ${index}`, enabled: index !== 203, version: 1, revision: 3 }));
    const api = {
      listProfiles: vi.fn(async (_organizationId: string | undefined, _includeDisabled: boolean, first = 0, max = 20, search = "") => profiles.filter(p => p.name.includes(search)).slice(first, first + max)),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "profile-204", profileRevision: 3, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["saml", "oidc"], branding: { name: "Last setup" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} allowRealmWide={allowRealmWide} onCreated={vi.fn()} onClose={vi.fn()} />);
    await screen.findByRole("option", { name: "Profile 0 · revision 3" });
    expect(api.listProfiles).toHaveBeenCalledTimes(1);
    await user.type(screen.getByRole("searchbox", { name: "Search setup profiles" }), "Profile 20");
    await screen.findByRole("option", { name: "Profile 204 · revision 3" });
    expect(screen.queryByRole("option", { name: "Profile 203 · revision 3" })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Setup profile" }), "profile-204");
    await screen.findByText(/Last setup.*revision 3/i);
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ organizationId: allowRealmWide ? undefined : "org-a", profileId: "profile-204", profileRevision: 3 }));
    expect(api.listProfiles).toHaveBeenLastCalledWith(allowRealmWide ? undefined : "org-a", false, 0, 20, "Profile 20", undefined);
  });

  it("uses a frozen profile preview and pins its revision at issuance", async () => {
    const api = {
      listProfiles: vi.fn().mockResolvedValue([{ id: "policy-1", name: "Acme policy", enabled: true, revision: 3, version: 4 }]),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "policy-1", profileRevision: 3, policyHash: "sha-123", ttlSeconds: 604800, policy: { allowedProtocols: ["oidc"], branding: { name: "Acme setup" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "policy-1");
    expect(await screen.findByText(/Acme setup.*revision 3/i)).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: "SAML" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ profileId: "policy-1", profileRevision: 3 }));
  });
  it("previews the realm default and pins the resolved profile revision", async () => {
    const api = {
      listProfiles: vi.fn().mockResolvedValue([]),
      previewDefaultProfile: vi.fn().mockResolvedValue({ profileId: "default-1", profileRevision: 5, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["saml", "oidc"], branding: { name: "Default setup" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    render(<CreateLinkModal api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    const user = userEvent.setup();
    expect(await screen.findByRole("heading", { name: /Default setup.*revision 5/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ profileId: "default-1", profileRevision: 5 }));
  });
  it("uses standard rules without inventing a saved profile or revision pin", async () => {
    const api = {
      listProfiles: vi.fn().mockResolvedValue([]),
      previewDefaultProfile: vi.fn().mockResolvedValue({ profileId: null, profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: blankPolicy() }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    expect(await screen.findByRole("heading", { name: /Identity provider setup.*standard rules/i })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Setup profile" })).toHaveValue("");
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith({ organizationId: "org-a", showOnLoginPage: false, allowedProviderTypes: ["saml", "oidc"], expirationSeconds: 604800, requireTwoSuccessfulTests: false });
  });
  it("keeps Create unavailable while the rules for a changed option load, then issues on the first click", async () => {
    const standard = { profileId: null, profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: blankPolicy() };
    let finish!: (value: typeof standard) => void;
    const api = {
      listProfiles: vi.fn().mockResolvedValue([]),
      previewDefaultProfile: vi.fn()
        .mockResolvedValueOnce(standard)
        .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; })),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await screen.findByRole("heading", { name: /standard rules/i });
    await user.click(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" }));
    const create = screen.getByRole("button", { name: "Create" });
    expect(create).toBeDisabled();
    await act(async () => finish(standard));
    expect(create).toBeEnabled();
    await user.click(create);
    expect(api.createLink).toHaveBeenCalledTimes(1);
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ requireTwoSuccessfulTests: true }));
  });
  it("adapts link options to a profile that permits only OIDC", async () => {
    const limited = { profileId: "oidc-only", profileRevision: 2, policyHash: "hash", ttlSeconds: 86400, policy: { allowedProtocols: ["oidc"], requireTwoSuccessfulTests: true, branding: { name: "OIDC setup" }, domains: { verificationRequired: false } } };
    const previewProfile = vi.fn(async (_id: string, request: { protocols?: string[] }) => {
      if (request.protocols?.includes("saml")) throw new Error("not allowed");
      return limited;
    });
    const api = { listProfiles: vi.fn().mockResolvedValue([{ id: "oidc-only", name: "OIDC", enabled: true, revision: 2 }]), previewProfile, createLink: vi.fn().mockResolvedValue({ id: "link" }) } as unknown as AdminApi;
    render(<CreateLinkModal api={api} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "oidc-only");
    expect(await screen.findByText(/OIDC setup.*revision 2/i)).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "SAML" })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeChecked();
    const requirement = screen.getByRole("checkbox", { name: "Require two successful sign-in tests" });
    await user.click(requirement);
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).not.toHaveBeenCalled();
    expect(requirement).toHaveAttribute("aria-invalid", "true");
  });
  it("ignores an older profile preview after another profile is selected", async () => {
    let resolveOld!: (value: unknown) => void;
    const old = new Promise(resolve => { resolveOld = resolve; });
    const view = (id: string) => ({ profileId: id, profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["saml", "oidc"], branding: { name: `${id} setup` }, domains: { verificationRequired: false } } });
    const api = {
      listProfiles: vi.fn().mockResolvedValue([{ id: "old", name: "Old", enabled: true, revision: 1 }, { id: "new", name: "New", enabled: true, revision: 1 }]),
      previewProfile: vi.fn((id: string) => id === "old" ? old : Promise.resolve(view("new"))), createLink: vi.fn(),
    } as unknown as AdminApi;
    render(<CreateLinkModal api={api} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    const user = userEvent.setup();
    const select = await screen.findByRole("combobox", { name: "Setup profile" });
    await user.selectOptions(select, "old");
    await user.selectOptions(select, "new");
    expect(await screen.findByText(/new setup.*revision 1/i)).toBeInTheDocument();
    await act(async () => resolveOld(view("old")));
    expect(screen.getByText(/new setup.*revision 1/i)).toBeInTheDocument();
    expect(screen.queryByText(/old setup.*revision 1/i)).not.toBeInTheDocument();
  });
  it("searches a bounded target page and selects a late match", async () => {
    const targets = Array.from({ length: 205 }, (_, index) => ({ id: `target-${index}`, alias: `Provider ${index}`, providerType: "oidc", organizationId: "org-a" }));
    const api = { listRotationTargets: vi.fn(async (_org: string, first = 0, max = 20, search = "") => targets.filter(t => t.alias.includes(search)).slice(first, first + max)), createLink: vi.fn().mockResolvedValue({ id: "link" }) } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    const target = await screen.findByRole("combobox", { name: "Existing connection" });
    await waitFor(() => expect(target.querySelectorAll("option")).toHaveLength(21));
    expect(api.listRotationTargets).toHaveBeenCalledTimes(1);
    await user.type(screen.getByRole("searchbox", { name: "Search connections" }), "Provider 204");
    await waitFor(() => expect(target.querySelector('[value="target-204"]')).toBeTruthy());
    expect(target).toHaveValue("");
    await user.selectOptions(target, "target-204");
    await user.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ targetIdentityProviderId: "target-204" })));
  });
  it.each(["CREATE", "ROTATE_CREDENTIALS"])("issues %s links with two tests required when the issuer selects the option", async (purpose) => {
    const user = userEvent.setup();
    const api = {
      listRotationTargets: vi.fn().mockResolvedValue([{ id: "internal-id", alias: "acme-saml", providerType: "saml", organizationId: "org-a" }]),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    render(<CreateLinkModal mode={purpose === "CREATE" ? "new" : "update"} api={api} organizations={[{ id: "org-a", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    if (purpose === "ROTATE_CREDENTIALS") {
      await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "internal-id");
    }
    const requirement = screen.getByRole("checkbox", { name: "Require two successful sign-in tests" });
    expect(requirement).not.toBeChecked();
    await user.click(requirement);
    await user.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ requireTwoSuccessfulTests: true })));
  });

  it("explains credential updates through supplemental help", async () => {
    const api = {
      listRotationTargets: vi.fn().mockResolvedValue([]),
      createLink: vi.fn(),
    } as unknown as AdminApi;

    render(
      <CreateLinkModal mode="update"
        api={api}
        organizations={[]}
        onCreated={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    await userEvent.setup().click(screen.getByRole("button", { name: "About allowed updates" }));
    expect(screen.getByRole("tooltip")).toHaveTextContent(/replaces the OIDC application password or SAML signing certificate/);
    expect(screen.queryByText(/endpoints or metadata/i)).not.toBeInTheDocument();
  });

  it("loads an organization-scoped target and submits only its immutable id", async () => {
    const user = userEvent.setup();
    const api = {
      listRotationTargets: vi.fn().mockResolvedValue([
        {
          id: "internal-id",
          alias: "acme-saml",
          displayName: "Acme SSO",
          providerType: "saml",
          organizationId: "org-a",
        },
      ]),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;

    render(
      <CreateLinkModal mode="update"
        api={api}
        organizations={[
          { id: "org-a", name: "Acme", alias: "acme", domains: [] },
        ]}
        onCreated={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    await waitFor(() =>
      expect(api.listRotationTargets).toHaveBeenCalledWith("org-a", 0, 20, "", undefined),
    );
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "internal-id");
    await user.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() =>
      expect(api.createLink).toHaveBeenCalledWith({
        purpose: "ROTATE_CREDENTIALS",
        targetIdentityProviderId: "internal-id",
        expirationSeconds: 7 * 86400,
        requireTwoSuccessfulTests: false,
      }),
    );
  });

  it("issues MAINTAIN only with a pinned capability profile and mandatory two tests", async () => {
    const user = userEvent.setup();
    const api = {
      listProfiles: vi.fn().mockResolvedValue([{ id: "maintenance", name: "Maintenance", enabled: true, revision: 7 }]),
      listRotationTargets: vi.fn().mockResolvedValue([{ id: "target", alias: "sso", providerType: "oidc", organizationId: "org" }]),
      inspectTarget: vi.fn().mockResolvedValue({ providerType: "oidc", displayName: "SSO", enabled: true, status: "READY", drift: false, credentialPresent: { clientSecret: true }, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: { authorizationUrl: "https://idp.example/auth" }, mappers: [], maintenanceCapabilities: [] }),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "maintenance", profileRevision: 7, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["oidc"], maintenanceCapabilities: ["ENDPOINTS"], requireTwoSuccessfulTests: true, branding: { name: "Acme" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    } as unknown as AdminApi;
    render(<CreateLinkModal mode="update" api={api} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    expect(await screen.findByText("Current connection health: READY")).toBeInTheDocument();
    expect(screen.getByText(/authorizationUrl: https:\/\/idp.example\/auth/)).toBeInTheDocument();
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    expect(await screen.findByText(/Allowed updates: Edit endpoints/)).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Require two successful sign-in tests" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith({ purpose: "MAINTAIN", targetIdentityProviderId: "target", profileId: "maintenance", profileRevision: 7, expirationSeconds: 604800, requireTwoSuccessfulTests: true });
  });

  it("refuses maintenance when the selected profile has no frozen capability", async () => {
    const api = {
      listProfiles: vi.fn().mockResolvedValue([{ id: "plain", name: "Plain", enabled: true, revision: 1 }]),
      listRotationTargets: vi.fn().mockResolvedValue([{ id: "target", alias: "sso", providerType: "oidc", organizationId: "org" }]),
      inspectTarget: vi.fn().mockResolvedValue({ providerType: "oidc", enabled: true, status: "READY", credentialPresent: {}, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: {}, mappers: [], maintenanceCapabilities: [] }),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "plain", profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["oidc"], maintenanceCapabilities: [], requireTwoSuccessfulTests: true, branding: { name: "Plain" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn(),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "plain");
    await screen.findByText(/Allowed updates: none/);
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getAllByText(/Choose a saved profile that allows at least one connection update/i)[0]).toBeInTheDocument();
    expect(api.createLink).not.toHaveBeenCalled();
  });

  it("keeps inspection bound to the selected target and blocks a disabled connection", async () => {
    let resolveOld!: (value: unknown) => void;
    const old = new Promise(resolve => { resolveOld = resolve; });
    const inspection = (name: string, enabled: boolean) => ({ providerType: "oidc", displayName: name, enabled, status: enabled ? "READY" : "DISABLED", drift: false, credentialPresent: {}, clientSecretRotationSupported: true, certificateChangesSupported: false, certificates: [], endpoints: {}, mappers: [], maintenanceCapabilities: [] });
    const api = {
      listProfiles: vi.fn().mockResolvedValue([{ id: "maintenance", name: "Maintenance", enabled: true, revision: 1 }]),
      listRotationTargets: vi.fn().mockResolvedValue([{ id: "old", alias: "Old", providerType: "oidc" }, { id: "new", alias: "New", providerType: "oidc" }]),
      inspectTarget: vi.fn((id: string) => id === "old" ? old : Promise.resolve(inspection("New", false))),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "maintenance", profileRevision: 1, policyHash: "hash", ttlSeconds: 604800, policy: { allowedProtocols: ["oidc"], maintenanceCapabilities: ["DISPLAY_NAME"], requireTwoSuccessfulTests: true, branding: { name: "Maintenance" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn(),
    } as unknown as AdminApi;
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "old");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "new");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    expect(await screen.findByText("Current connection health: DISABLED")).toBeInTheDocument();
    await act(async () => resolveOld(inspection("Old", true)));
    expect(screen.getByText("Current connection health: DISABLED")).toBeInTheDocument();
    expect(screen.queryByText("Current connection health: READY")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getByRole("link", { name: "The existing connection is disabled." })).toBeInTheDocument();
    expect(api.createLink).not.toHaveBeenCalled();
  });

  const mapping: MappingRule = { id: "email", label: "Email", target: "email", required: false, sourceEditable: true,
    defaultSourceByProtocol: { oidc: { kind: "OIDC_CLAIM", name: "email" } } };
  const maintenanceApi = (protocol: "oidc" | "saml", capabilities: MaintenanceCapability[],
    clientSecretRotationSupported: boolean, certificateChangesSupported: boolean, mappings: MappingRule[] = [],
    certificates: TargetInspection["certificates"] = [], status = "READY") => ({
      listProfiles: vi.fn().mockResolvedValue([{ id: "maintenance", name: "Maintenance", enabled: true, revision: 1 }]),
      listRotationTargets: vi.fn().mockResolvedValue([{ id: "target", alias: "sso", providerType: protocol, organizationId: "org" }]),
      inspectTarget: vi.fn().mockResolvedValue({ providerType: protocol, displayName: "SSO", enabled: true, status, drift: false,
        clientSecretRotationSupported, certificateChangesSupported, credentialPresent: {}, certificates, endpoints: {}, mappers: [], maintenanceCapabilities: [] }),
      previewProfile: vi.fn().mockResolvedValue({ profileId: "maintenance", profileRevision: 1, policyHash: "hash", ttlSeconds: 604800,
        policy: { allowedProtocols: [protocol], maintenanceCapabilities: capabilities, mappings, requireTwoSuccessfulTests: true,
          branding: { name: "Maintenance" }, domains: { verificationRequired: false } } }),
      createLink: vi.fn().mockResolvedValue({ id: "link" }),
    });

  it.each([
    { name: "OIDC private-key JWT cannot rotate a client secret", protocol: "oidc" as const, capabilities: ["CREDENTIAL_ROTATION"] as MaintenanceCapability[], secret: false, certificate: false, mappings: [] as MappingRule[] },
    { name: "SAML without signature validation cannot change certificates", protocol: "saml" as const, capabilities: ["CERTIFICATE_ADD", "CERTIFICATE_REPLACE", "CERTIFICATE_RETIRE"] as MaintenanceCapability[], secret: false, certificate: false, mappings: [] as MappingRule[] },
    { name: "OIDC profile mapping without an OIDC default source is unusable", protocol: "oidc" as const, capabilities: ["PROFILE_MAPPINGS"] as MaintenanceCapability[], secret: true, certificate: false, mappings: [{ ...mapping, defaultSourceByProtocol: { saml: { kind: "SAML_ATTRIBUTE_NAME" as const, name: "email" } } }] },
    { name: "a username-only mapping cannot be changed", protocol: "oidc" as const, capabilities: ["PROFILE_MAPPINGS"] as MaintenanceCapability[], secret: true, certificate: false, mappings: [{ ...mapping, target: "username" }] },
  ])("blocks a maintenance link when $name", async ({ protocol, capabilities, secret, certificate, mappings }) => {
    const api = maintenanceApi(protocol, capabilities, secret, certificate, mappings);
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api as unknown as AdminApi} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await screen.findByText("Current connection health: READY");
    if (capabilities.includes("CREDENTIAL_ROTATION")) expect(screen.getByText(/Client-secret rotation unavailable/)).toBeInTheDocument();
    if (capabilities.some(capability => capability.startsWith("CERTIFICATE_"))) expect(screen.getByText(/Signing certificate changes unavailable.*configured certificates/)).toBeInTheDocument();
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    await screen.findByText(/Allowed updates:/);
    if (capabilities.includes("PROFILE_MAPPINGS")) expect(screen.getByText(/Editable mapping selections: none/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getAllByText(/None of the updates allowed by this profile apply to this connection/i)[0]).toBeInTheDocument();
    expect(api.createLink).not.toHaveBeenCalled();
  });

  it.each([
    { name: "supported OIDC credential rotation", protocol: "oidc" as const, capabilities: ["CREDENTIAL_ROTATION"] as MaintenanceCapability[], secret: true, certificate: false, mappings: [] as MappingRule[] },
    { name: "supported SAML certificate update", protocol: "saml" as const, capabilities: ["CERTIFICATE_REPLACE"] as MaintenanceCapability[], secret: false, certificate: true, mappings: [] as MappingRule[] },
    { name: "a valid structural change alongside unusable credential rotation", protocol: "oidc" as const, capabilities: ["CREDENTIAL_ROTATION", "DISPLAY_NAME"] as MaintenanceCapability[], secret: false, certificate: false, mappings: [] as MappingRule[] },
    { name: "an applicable non-username mapping rule", protocol: "oidc" as const, capabilities: ["PROFILE_MAPPINGS"] as MaintenanceCapability[], secret: false, certificate: false, mappings: [mapping] },
  ])("issues maintenance for $name", async ({ protocol, capabilities, secret, certificate, mappings }) => {
    const api = maintenanceApi(protocol, capabilities, secret, certificate, mappings);
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api as unknown as AdminApi} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await screen.findByText("Current connection health: READY");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    await screen.findByText(/Allowed updates:/);
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ purpose: "MAINTAIN", profileId: "maintenance", targetIdentityProviderId: "target" }));
  });

  const certificates = (count: number, status = "CURRENT"): TargetInspection["certificates"] =>
    Array.from({ length: count }, (_, index) => ({ fingerprint: `fingerprint-${index}`, notBefore: 1, notAfter: 9999999999, status }));

  it.each([
    { name: "ADD with a full five-certificate trust set", capability: "CERTIFICATE_ADD" as MaintenanceCapability, certificates: certificates(5), status: "READY", reason: /five signing certificates/i },
    { name: "RETIRE with no certificates", capability: "CERTIFICATE_RETIRE" as MaintenanceCapability, certificates: certificates(0), status: "MISSING_CERTIFICATE", reason: /no currently valid/i },
    { name: "RETIRE with only expired certificates", capability: "CERTIFICATE_RETIRE" as MaintenanceCapability, certificates: certificates(2, "EXPIRED"), status: "NO_CURRENT_CERTIFICATE", reason: /no currently valid/i },
    { name: "REPLACE with an unparseable existing trust set", capability: "CERTIFICATE_REPLACE" as MaintenanceCapability, certificates: certificates(0), status: "INVALID_CERTIFICATE", reason: /could not be inspected/i },
  ])("blocks $name", async ({ capability, certificates: current, status, reason }) => {
    const api = maintenanceApi("saml", [capability], false, true, [], current, status);
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api as unknown as AdminApi} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await screen.findByText(`Current connection health: ${status}`);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    await screen.findByText(/Allowed updates:/);
    expect(screen.getByText(reason)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(screen.getAllByText(/None of the updates allowed by this profile apply to this connection/i)[0]).toBeInTheDocument();
    expect(api.createLink).not.toHaveBeenCalled();
  });

  it.each([
    { name: "ADD with room for one more certificate", capabilities: ["CERTIFICATE_ADD"] as MaintenanceCapability[], certificates: certificates(4), status: "READY" },
    { name: "RETIRE with a currently valid certificate", capabilities: ["CERTIFICATE_RETIRE"] as MaintenanceCapability[], certificates: certificates(1, "EXPIRING"), status: "CERTIFICATE_ATTENTION" },
    { name: "REPLACE with an expired but parseable old certificate", capabilities: ["CERTIFICATE_REPLACE"] as MaintenanceCapability[], certificates: certificates(1, "EXPIRED"), status: "NO_CURRENT_CERTIFICATE" },
    { name: "a structural fallback when ADD is full", capabilities: ["CERTIFICATE_ADD", "DISPLAY_NAME"] as MaintenanceCapability[], certificates: certificates(5), status: "READY" },
  ])("issues $name", async ({ capabilities, certificates: current, status }) => {
    const api = maintenanceApi("saml", capabilities, false, true, [], current, status);
    const user = userEvent.setup();
    render(<CreateLinkModal mode="update" api={api as unknown as AdminApi} organizations={[{ id: "org", name: "Org", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "target");
    await user.selectOptions(screen.getByRole("combobox", { name: "Allowed updates" }), "MAINTAIN");
    await screen.findByText(`Current connection health: ${status}`);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "maintenance");
    await screen.findByText(/Allowed updates:/);
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ purpose: "MAINTAIN", targetIdentityProviderId: "target" }));
  });
});


it("links invalid expiry errors to the field and revalidates corrected fractional days", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), createLink: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<CreateLinkModal api={api} organizations={[{ id: "org", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  const field = screen.getByRole("spinbutton", { name: "Expires after (days)" });
  await user.clear(field); await user.type(field, "31"); await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).not.toHaveBeenCalled(); expect(field).toHaveAttribute("aria-invalid", "true");
  await user.clear(field); await user.type(field, "0.5"); expect(field).not.toHaveAttribute("aria-invalid", "true");
});

it("issues ordinary links without asking for domain overrides", async () => {
  const api = { listProfiles: vi.fn().mockResolvedValue([]), createLink: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<CreateLinkModal api={api} organizations={[{ id: "org", name: "Acme", domains: ["example.com"] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  expect(screen.queryByRole("textbox", { name: "Allowed organization domains" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ organizationId: "org" }));
});

it("retains a context organization outside the directory page while searching update filters", async () => {
  const api = {
    listProfiles: vi.fn().mockResolvedValue([]),
    listOrganizations: vi.fn(async (_first: number, _max: number, search: string) => search ? [{ id: "other", name: "Other customer", domains: [] }] : Array.from({ length: 20 }, (_, index) => ({ id: `org-${index}`, name: `Organization ${index}`, domains: [] }))),
    getTarget: vi.fn().mockResolvedValue({ id: "shared", alias: "Shared SSO", providerType: "oidc", organizationIds: ["later", "other"] }),
    listRotationTargets: vi.fn().mockResolvedValue([{ id: "shared", alias: "Shared SSO", providerType: "oidc", organizationIds: ["later", "other"] }]),
    createLink: vi.fn().mockResolvedValue({ id: "issued" }),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal mode="update" initialScope="later" connection={{ id: "shared", alias: "Shared SSO", providerType: "oidc", organizationIds: ["later", "other"] }} api={api} organizations={[{ id: "later", name: "Later customer", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  expect(screen.getByRole("combobox", { name: "Find connections in" })).toHaveValue("later");
  await user.type(screen.getByRole("textbox", { name: "Search organizations for find connections in" }), "Other");
  await screen.findByRole("option", { name: "Other customer" });
  expect(screen.getByRole("option", { name: "Later customer" })).toBeInTheDocument();
  await user.selectOptions(screen.getByRole("combobox", { name: "Find connections in" }), "other");
  await user.selectOptions(await screen.findByRole("combobox", { name: "Existing connection" }), "shared");
  await user.click(screen.getByRole("button", { name: "Create" }));
  expect(api.createLink).toHaveBeenCalledWith(expect.objectContaining({ purpose: "ROTATE_CREDENTIALS", targetIdentityProviderId: "shared" }));
  expect(api.createLink).not.toHaveBeenCalledWith(expect.objectContaining({ organizationId: "other" }));
  expect(api.listOrganizations).toHaveBeenLastCalledWith(0, 20, "Other");
});

it("keeps remotely selected organization names when switching connection modes", async () => {
  const api = {
    listOrganizations: vi.fn(async (_first: number, _max: number, search: string) => search ? [{ id: "later", name: "Later customer", domains: [] }] : []),
    listRotationTargets: vi.fn().mockResolvedValue([{ id: "native", alias: "Company SSO", providerType: "oidc", organizationIds: ["later"] }]),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal api={api} organizations={[]} allowRealmWide onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.type(screen.getByRole("textbox", { name: "Search available organizations" }), "Later");
  await user.click(await screen.findByRole("checkbox", { name: "Later customer" }));
  await user.click(screen.getByRole("radio", { name: "Update an existing connection" }));
  expect(screen.getByRole("option", { name: "Later customer" })).toBeInTheDocument();
  const picker = () => screen.getByRole("combobox", { name: "Existing connection" });
  await user.selectOptions(picker(), "native");
  expect(picker()).toHaveValue("native");
  await user.click(screen.getByRole("radio", { name: "Set up a new connection" }));
  expect(screen.getByRole("button", { name: "Remove Later customer" })).toBeVisible();
  await user.click(screen.getByRole("radio", { name: "Update an existing connection" }));
  expect(picker()).toHaveValue("");
});

it("uses the bounded directory page to name every visible association of a shared update", async () => {
  const connection = { id: "shared", alias: "Shared SSO", providerType: "oidc", organizationIds: ["subsidiary", "acme"] };
  const subsidiary = { id: "subsidiary", name: "Example Subsidiary", domains: [] };
  const api = {
    listOrganizations: vi.fn(async (_first: number, _max: number, search: string) => search
      ? [{ id: "other", name: "Other customer", domains: [] }]
      : [subsidiary, { id: "acme", name: "Acme Demo", domains: [] }]),
    getTarget: vi.fn().mockResolvedValue(connection),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<CreateLinkModal mode="update" connection={connection} api={api} organizations={[subsidiary]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByRole("option", { name: "Acme Demo" });
  const associations = within(await screen.findByRole("region", { name: "Connection organizations" }));
  await waitFor(() => expect(associations.getByText("Example Subsidiary, Acme Demo")).toBeVisible());
  await user.type(screen.getByRole("textbox", { name: "Search organizations for find connections in" }), "Other");
  await screen.findByRole("option", { name: "Other customer" });
  expect(associations.getByText("Example Subsidiary, Acme Demo")).toBeVisible();
  expect(associations.queryByText(/Other customer/)).not.toBeInTheDocument();
  expect(api.listOrganizations).toHaveBeenCalledTimes(2);
  expect(vi.mocked(api.listOrganizations).mock.calls.every(([first, max]) => first === 0 && max === 20)).toBe(true);
});

it("discards shared-association names and late directory pages when the API scope changes", async () => {
  const connection = { id: "shared", alias: "Shared SSO", providerType: "oidc", organizationIds: ["subsidiary", "acme"] };
  const subsidiary = { id: "subsidiary", name: "Example Subsidiary", domains: [] };
  let resolveOld!: (items: { id: string; name: string; domains: string[] }[]) => void;
  let resolveNew!: (items: { id: string; name: string; domains: string[] }[]) => void;
  const oldApi = {
    listOrganizations: vi.fn().mockResolvedValueOnce([subsidiary, { id: "acme", name: "Acme Demo", domains: [] }])
      .mockReturnValueOnce(new Promise((resolve) => { resolveOld = resolve; })),
    getTarget: vi.fn().mockResolvedValue(connection),
  } as unknown as AdminApi;
  const nextApi = {
    listOrganizations: vi.fn().mockReturnValue(new Promise((resolve) => { resolveNew = resolve; })),
    getTarget: vi.fn().mockResolvedValue(connection),
  } as unknown as AdminApi;
  const user = userEvent.setup();
  const view = render(<CreateLinkModal mode="update" connection={connection} api={oldApi} organizations={[subsidiary]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await screen.findByText("Example Subsidiary, Acme Demo");
  await user.type(screen.getByRole("textbox", { name: "Search organizations for find connections in" }), "Stale");
  await waitFor(() => expect(oldApi.listOrganizations).toHaveBeenCalledTimes(2));
  view.rerender(<CreateLinkModal mode="update" connection={connection} api={nextApi} organizations={[]} onCreated={vi.fn()} onClose={vi.fn()} />);
  const associations = await screen.findByRole("region", { name: "Connection organizations" });
  expect(associations).not.toHaveTextContent("Acme Demo");
  expect(associations).not.toHaveTextContent("Example Subsidiary");
  await act(async () => resolveOld([{ id: "acme", name: "Stale customer", domains: [] }]));
  expect(associations).not.toHaveTextContent("Stale customer");
  await act(async () => resolveNew([
    { id: "subsidiary", name: "New Subsidiary", domains: [] },
    { id: "acme", name: "New Acme", domains: [] },
  ]));
  expect(await screen.findByText("New Subsidiary, New Acme")).toBeVisible();
});

it("retains rejected link options and explains the profile limit instead of silently resetting the lifetime", async () => {
  const baseline = { profileId: "limited", profileRevision: 1, policyHash: "hash", ttlSeconds: 86400, policy: { allowedProtocols: ["saml", "oidc"], maxTtlSeconds: 172800, requireTwoSuccessfulTests: false, branding: { name: "Limited" }, domains: { verificationRequired: false } } };
  const api = { listProfiles: vi.fn().mockResolvedValue([{ id: "limited", name: "Limited", enabled: true, revision: 1 }]), previewProfile: vi.fn(async (_: string, request: { ttlSeconds?: number }) => { if (request.ttlSeconds && request.ttlSeconds > 172800) throw new Error("policy limit"); return baseline; }), createLink: vi.fn() } as unknown as AdminApi;
  const user = userEvent.setup(); render(<CreateLinkModal api={api} organizations={[{ id: "org", name: "Acme", domains: [] }]} onCreated={vi.fn()} onClose={vi.fn()} />);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Setup profile" }), "limited"); await screen.findByRole("heading", { name: /Limited.*revision 1/ });
  const field = screen.getByRole("spinbutton", { name: "Expires after (days)" }); await user.clear(field); await user.type(field, "3");
  await screen.findByText(/These options do not match the saved profile/);
  expect(field).toHaveValue(3); await user.click(screen.getByRole("button", { name: "Create" })); expect(api.createLink).not.toHaveBeenCalled(); expect(field).toHaveAttribute("aria-invalid", "true");
});
