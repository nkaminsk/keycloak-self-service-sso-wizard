import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, expect, it, vi } from "vitest";
import type { AdminApi } from "./api";
import { OrganizationPicker } from "./OrganizationPicker";

afterEach(cleanup);
it("bounds selection at 50 while preserving checked organizations through search and paging", async () => {
  function Harness() {
    const [ids, setIds] = useState<string[]>([]);
    return (
      <OrganizationPicker
        organizations={Array.from({ length: 25 }, (_, index) => ({
          id: `org-${index}`,
          name: `Organization ${index}`,
          domains: [],
        }))}
        selectedIds={ids}
        reservedCount={49}
        onChange={setIds}
      />
    );
  }
  const user = userEvent.setup();
  render(<Harness />);
  await user.click(screen.getByRole("checkbox", { name: "Organization 0" }));
  expect(screen.getByRole("checkbox", { name: "Organization 1" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Next available organizations" }));
  expect(screen.getByRole("checkbox", { name: "Organization 20" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Remove Organization 0" }));
  expect(screen.getByRole("checkbox", { name: "Organization 20" })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: "Previous available organizations" }));
  await user.click(screen.getByRole("checkbox", { name: "Organization 0" }));
  await user.type(
    screen.getByRole("textbox", { name: "Search available organizations" }),
    "Organization 0",
  );
  expect(screen.getByRole("checkbox", { name: "Organization 0" })).toBeChecked();
  expect(screen.getByRole("button", { name: "Previous available organizations" })).toBeDisabled();
  await user.click(screen.getByRole("checkbox", { name: "Organization 0" }));
  await user.clear(screen.getByRole("textbox", { name: "Search available organizations" }));
  expect(screen.getByRole("checkbox", { name: "Organization 1" })).toBeEnabled();
});

it("searches a large directory remotely and keeps selected names removable between pages", async () => {
  const directory = Array.from({ length: 5000 }, (_, index) => ({
    id: `org-${index}`, name: `Organization ${index}`, alias: `customer-${index}`, domains: [],
  }));
  const listOrganizations = vi.fn(async (first: number, max: number, search: string, after?: string) => {
    const matches = directory.filter(org => `${org.name} ${org.alias}`.includes(search));
    const start = after ? matches.findIndex(org => org.id === after) + 1 : first;
    return matches.slice(start, start + max);
  });
  const api = { listOrganizations } as unknown as AdminApi;
  function Harness() {
    const [ids, setIds] = useState<string[]>([]);
    return <OrganizationPicker api={api} selectedIds={ids} onChange={setIds} />;
  }
  const user = userEvent.setup();
  render(<Harness />);
  await user.click(await screen.findByRole("checkbox", { name: "Organization 0" }));
  await user.click(screen.getByRole("button", { name: "Next available organizations" }));
  await screen.findByRole("checkbox", { name: "Organization 20" });
  expect(screen.getByRole("button", { name: "Remove Organization 0" })).toBeVisible();
  await user.type(screen.getByRole("textbox", { name: "Search available organizations" }), "customer-4999");
  await user.click(await screen.findByRole("checkbox", { name: "Organization 4999" }));
  expect(listOrganizations).toHaveBeenLastCalledWith(0, 20, "customer-4999");
  expect(listOrganizations.mock.calls.every(([, max]) => max === 20)).toBe(true);
  await user.click(screen.getByRole("button", { name: "Remove Organization 0" }));
  expect(screen.queryByRole("button", { name: "Remove Organization 0" })).not.toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Organization 4999" })).toBeChecked();
});

it("discards names and late directory responses when the API scope changes", async () => {
  let resolve!: (items: { id: string; name: string; domains: string[] }[]) => void;
  const oldApi = { listOrganizations: vi.fn().mockReturnValue(new Promise((done) => { resolve = done; })) } as unknown as AdminApi;
  const nextApi = { listOrganizations: vi.fn().mockResolvedValue([{ id: "same", name: "New customer", domains: [] }]) } as unknown as AdminApi;
  const view = render(<OrganizationPicker api={oldApi} organizations={[{ id: "same", name: "Old customer", domains: [] }]} selectedIds={["same"]} onChange={vi.fn()} />);
  await waitFor(() => expect(oldApi.listOrganizations).toHaveBeenCalled());
  view.rerender(<OrganizationPicker api={nextApi} selectedIds={["same"]} onChange={vi.fn()} />);
  await screen.findByRole("checkbox", { name: "New customer" });
  await act(async () => resolve([{ id: "same", name: "Stale customer", domains: [] }]));
  expect(screen.queryByRole("button", { name: "Remove Old customer" })).not.toBeInTheDocument();
  expect(screen.queryByRole("checkbox", { name: "Stale customer" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Remove New customer" })).toBeVisible();
});
