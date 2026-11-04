import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { WorkspaceDirectoryPicker } from "./WorkspaceDirectoryPicker";
import type { WorkspaceApi } from "./api";
import { Modal } from "@patternfly/react-core";

const realm = { id: "realm-123", name: "customer", displayName: "Customer realm" };
afterEach(cleanup);
it("dismisses the open picker before the containing modal on Escape", async () => {
  const user = userEvent.setup(); const onClose = vi.fn();
  render(<Modal title="Realm chooser" isOpen onClose={onClose}><WorkspaceDirectoryPicker api={apiFor()} kind="realm" onSelect={vi.fn()} /></Modal>);
  const input = screen.getByRole("combobox");
  await user.click(input); await screen.findByRole("option");
  await user.keyboard("{ArrowDown}{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  expect(input).toHaveFocus();
  expect(input).toHaveAttribute("aria-expanded", "false");
  await user.keyboard("{Escape}");
  expect(onClose).toHaveBeenCalledTimes(1);
});
function apiFor() {
  return { realms: vi.fn().mockResolvedValue({ items: [realm], total: 1, first: 0, max: 20 }) } as unknown as WorkspaceApi;
}

it("labels native realm names and organization aliases separately from display names", async () => {
 const api = { ...apiFor(), organizations: vi.fn().mockResolvedValue({ items: [{ id: "org-id", name: "Acme company", alias: "acme-native", realm }], total: 1, first: 0, max: 20 }) } as unknown as WorkspaceApi;
 const user = userEvent.setup();
 const view = render(<WorkspaceDirectoryPicker api={api} kind="realm" value={realm} onSelect={vi.fn()} />);
 expect(screen.getByRole("combobox")).toHaveAccessibleDescription(/Realm name: customer.*ID: realm-123/);
 await user.click(screen.getByRole("combobox"));
 expect(await screen.findByRole("option")).toHaveTextContent("Display name: Customer realm");
 view.rerender(<WorkspaceDirectoryPicker api={api} kind="organization" onSelect={vi.fn()} />);
 await user.click(screen.getByRole("combobox"));
 const option = await screen.findByRole("option");
 expect(option).toHaveTextContent("Name: Acme company");
 expect(option).toHaveTextContent("Alias: acme-native");
 expect(option).toHaveTextContent("Realm name: customer");
 expect(option).toHaveTextContent("ID: org-id");
});

it("retains the selected realm while opening and replaces it only after choosing a search result", async () => {
  const onSelect = vi.fn(), user = userEvent.setup();
  render(<WorkspaceDirectoryPicker api={apiFor()} kind="realm" value={realm} onSelect={onSelect} />);
  const input = screen.getByRole("combobox", { name: "Realm" });
  await user.click(input);
  expect(input).toHaveValue("Customer realm");
  expect(input).toHaveAccessibleDescription(/customer.*realm-123/);
  const option = await screen.findByRole("option");
  expect(option).toHaveTextContent("customer");
  expect(option).toHaveTextContent("realm-123");
  await user.type(input, "cust");
  expect(input).toHaveValue("cust");
  expect(onSelect).not.toHaveBeenCalled();
  await user.click(await screen.findByRole("option"));
  expect(onSelect).toHaveBeenCalledWith(realm);
  expect(input).toHaveValue("Customer realm");
});

it("opens with a visible toggle and dismisses from an option without escaping to its parent", async () => {
  const escaped = vi.fn(), user = userEvent.setup();
  render(<div onKeyDown={escaped}><WorkspaceDirectoryPicker api={apiFor()} kind="realm" onSelect={vi.fn()} /></div>);
  const toggle = screen.getByRole("button", { name: "Show realm choices" });
  await user.click(toggle);
  const option = await screen.findByRole("option");
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  fireEvent.keyDown(screen.getByRole("combobox"), { key: "ArrowDown" });
  expect(option).toHaveFocus();
  escaped.mockClear();
  fireEvent.keyDown(option, { key: "Escape" });
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  expect(screen.getByRole("combobox")).toHaveFocus();
  expect(escaped).not.toHaveBeenCalled();
  await user.click(screen.getByRole("combobox"));
  expect(screen.getByRole("combobox")).toHaveAttribute("aria-expanded", "true");
});

it("does not repeat a realm name when its display name is identical", async () => {
  const api = apiFor();
  vi.mocked(api.realms).mockResolvedValue({ items: [{ ...realm, displayName: "customer" }], total: 1, first: 0, max: 20 });
  render(<WorkspaceDirectoryPicker api={api} kind="realm" onSelect={vi.fn()} />);
  await userEvent.click(screen.getByRole("combobox"));
  const option = await screen.findByRole("option");
  expect(within(option).getAllByText("customer", { exact: true })).toHaveLength(1);
  expect(option).toHaveTextContent("realm-123");
});

it.each(["selection", "Close"])("returns focus to search after %s without reopening the menu", async action => {
  const user = userEvent.setup();
  render(<WorkspaceDirectoryPicker api={apiFor()} kind="realm" onSelect={vi.fn()} />);
  const input = screen.getByRole("combobox");
  await user.click(input);
  const option = await screen.findByRole("option");
  await user.click(action === "selection" ? option : screen.getByRole("button", { name: "Close" }));
  expect(input).toHaveFocus();
  expect(input).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
});

it("allows Tab to leave the menu without returning focus to search", async () => {
  const user = userEvent.setup();
  render(<><WorkspaceDirectoryPicker api={apiFor()} kind="realm" onSelect={vi.fn()} /><button>Next field</button></>);
  await user.click(screen.getByRole("combobox"));
  await screen.findByRole("option");
  screen.getByRole("button", { name: "Close" }).focus();
  await user.tab();
  expect(screen.getByRole("button", { name: "Next field" })).toHaveFocus();
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
});
