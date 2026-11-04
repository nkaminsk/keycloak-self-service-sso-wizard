import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import { AppFrame } from "./AppFrame";

afterEach(() => {
  cleanup();
  document.querySelector("base")?.remove();
  window.history.replaceState(null, "", "/");
});

it("opens the guide separately without copying administration query parameters", () => {
  window.history.replaceState(null, "", "/realms/master/idp-setup/admin?view=links");
  render(<AppFrame realm="customer"><p>Links</p></AppFrame>);
  const guide = screen.getByRole("link", { name: "User guide" });
  expect(guide).toHaveAttribute("href", "/realms/master/idp-setup/admin?guide=1#start");
  expect(guide).toHaveAttribute("target", "_blank");
  expect(guide).toHaveAttribute("rel", "noopener");
});

it("keeps the admin skip link on the current document even with the injected wizard base URL", async () => {
  window.history.replaceState(null, "", "/admin/realms/customer/idp-setup-links/console?view=links");
  const base = document.createElement("base");
  base.href = "/realms/customer/idp-setup/";
  document.head.append(base);
  render(<AppFrame realm="customer"><p>Links</p></AppFrame>);
  const skip = screen.getByRole("link", { name: "Skip to content" }) as HTMLAnchorElement;
  expect(new URL(skip.href).pathname).toBe("/admin/realms/customer/idp-setup-links/console");
  await userEvent.setup().click(skip);
  expect(screen.getByRole("main")).toHaveFocus();
  expect(window.location.pathname).toBe("/admin/realms/customer/idp-setup-links/console");
});
