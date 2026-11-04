import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi } from "./api";
import { AddConnectionOrganizationsModal } from "./AddConnectionOrganizationsModal";
import type { ConnectionSummary } from "./types";

afterEach(cleanup);
const connection: ConnectionSummary = {
  id: "provider",
  alias: "Customer SSO",
  providerType: "oidc",
  organizationIds: ["a"],
  shared: false,
  updateAllowed: true,
  linkOrganizationsAllowed: true,
  enabled: true,
};
it.each(["unmount", "api change"])("ignores late association success after %s", async (change) => {
  let resolve!: (value: ConnectionSummary) => void;
  const api = {
    listOrganizations: vi.fn().mockResolvedValue([{ id: "b", name: "Beta", domains: [] }]),
    addConnectionOrganizations: vi.fn().mockReturnValue(
      new Promise<ConnectionSummary>((complete) => {
        resolve = complete;
      }),
    ),
  } as unknown as AdminApi;
  const onAdded = vi.fn(),
    user = userEvent.setup();
  const view = render(
    <AddConnectionOrganizationsModal
      api={api}
      connection={connection}
      onAdded={onAdded}
      onClose={vi.fn()}
    />,
  );
  const fieldset = screen.getByRole("group", { name: "Organizations to add" });
  expect(fieldset).toHaveStyle({ padding: "0px", margin: "0px" });
  expect(fieldset.style.borderWidth).toBe("0px");
  expect(fieldset.style.minWidth).toBe("0px");
  await user.click(await screen.findByRole("checkbox", { name: "Beta" }));
  await user.click(screen.getByRole("button", { name: "Add selected organizations" }));
  if (change === "unmount") view.unmount();
  else
    view.rerender(
      <AddConnectionOrganizationsModal
        api={{ ...api } as AdminApi}
        connection={connection}
        onAdded={onAdded}
        onClose={vi.fn()}
      />,
    );
  await act(async () => resolve({ ...connection, organizationIds: ["a", "b"], shared: true }));
  expect(onAdded).not.toHaveBeenCalled();
});

it("counts existing associations toward the plugin limit and keeps searched choices removable", async () => {
  const listOrganizations = vi.fn(async (_first: number, _max: number, search: string) =>
    [{ id: search ? "last" : "next", name: search ? "Last customer" : "Next customer", domains: [] }],
  );
  const api = { listOrganizations, addConnectionOrganizations: vi.fn().mockResolvedValue(connection) } as unknown as AdminApi;
  const user = userEvent.setup();
  render(<AddConnectionOrganizationsModal api={api} connection={{ ...connection, organizationIds: Array.from({ length: 49 }, (_, index) => `linked-${index}`) }} onAdded={vi.fn()} onClose={vi.fn()} />);
  await user.click(await screen.findByRole("checkbox", { name: "Next customer" }));
  await user.type(screen.getByRole("textbox", { name: "Search available organizations" }), "Last");
  expect(await screen.findByRole("checkbox", { name: "Last customer" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Remove Next customer" }));
  expect(screen.getByRole("checkbox", { name: "Last customer" })).toBeEnabled();
  await user.click(screen.getByRole("checkbox", { name: "Last customer" }));
  await user.click(screen.getByRole("button", { name: "Add selected organizations" }));
  expect(api.addConnectionOrganizations).toHaveBeenCalledWith("provider", ["last"]);
  expect(listOrganizations).toHaveBeenLastCalledWith(0, 20, "Last");
});
