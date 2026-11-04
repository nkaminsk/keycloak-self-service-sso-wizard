import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import { AdminGuide } from "./AdminGuide";

afterEach(() => {
  cleanup();
  document.querySelector("base")?.remove();
  window.history.replaceState(null, "", "/");
});

it("opens a bookmarked topic and falls back safely for an unknown hash", async () => {
  window.history.replaceState(null, "", "/realms/master/idp-setup/admin?guide=1#profiles");
  const view = render(<AdminGuide />);
  expect(screen.getByRole("heading", { level: 1, name: "Profiles" })).toHaveFocus();
  expect(screen.getByRole("link", { name: "Profiles", current: "page" })).toBeVisible();
  await act(async () => {
    window.location.hash = "unknown-topic";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  expect(screen.getByRole("heading", { level: 1, name: "Start here" })).toHaveFocus();
  expect(screen.getByRole("link", { name: "Start here", current: "page" })).toBeVisible();
  view.unmount();
});

it("keeps topic links in the guide document and follows previous and next topics", async () => {
  window.history.replaceState(null, "", "/realms/master/idp-setup/admin?guide=1");
  const base = document.createElement("base");
  base.href = "/realms/customer/idp-setup/";
  document.head.append(base);
  render(<AdminGuide />);
  const next = screen.getByRole("link", { name: "Next: Create a link" });
  expect(next).toHaveAttribute("href", "/realms/master/idp-setup/admin?guide=1#create-a-link");
  await userEvent.setup().click(next);
  await waitFor(() => {
    expect(screen.getByRole("heading", { level: 1, name: "Create a link" })).toHaveFocus();
  });
  const topics = screen.getByRole("navigation", { name: "Guide topics" });
  expect(within(topics).getByRole("link", { name: "Create a link" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await userEvent.setup().click(screen.getByRole("link", { name: "Previous: Start here" }));
  await waitFor(() => {
    expect(screen.getByRole("heading", { level: 1, name: "Start here" })).toHaveFocus();
  });
  expect(window.location.pathname).toBe("/realms/master/idp-setup/admin");
  expect(window.location.search).toBe("?guide=1");
});

it("updates the active topic when browser history moves backward and forward", async () => {
  window.history.replaceState(null, "", "/realms/master/idp-setup/admin?guide=1#start");
  render(<AdminGuide />);
  await userEvent.setup().click(screen.getByRole("link", { name: "API" }));
  await waitFor(() => {
    expect(screen.getByRole("heading", { level: 1, name: "API" })).toHaveFocus();
  });
  window.history.back();
  await waitFor(() => {
    expect(screen.getByRole("heading", { level: 1, name: "Start here" })).toHaveFocus();
  });
  window.history.forward();
  await waitFor(() => {
    expect(screen.getByRole("heading", { level: 1, name: "API" })).toHaveFocus();
  });
});

it("keeps API purpose choices in separate readable list items", () => {
  window.history.replaceState(null, "", "/?guide=1#api"); render(<AdminGuide />);
  const row = screen.getByRole("row", { name: /^purpose / });
  const items = within(row).getAllByRole("listitem");
  expect(items).toHaveLength(3);
  expect(items[0]).toHaveTextContent("CREATE"); expect(items[1]).toHaveTextContent("ROTATE_CREDENTIALS"); expect(items[2]).toHaveTextContent("MAINTAIN");
});
