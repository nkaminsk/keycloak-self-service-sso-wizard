import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { LinkDetail } from "./LinkDetail";
import type { SetupLink } from "./types";

afterEach(cleanup);

function show(overrides: Partial<SetupLink>) {
  render(<LinkDetail serverBaseUrl="https://keycloak.test/auth" realm="customer" link={{
    id: "invitation", purpose: "CREATE", status: "DRAFT_CREATED", allowedProviderTypes: ["oidc"],
    createdAt: 1800000000, expiresAt: 1800003600, pendingIdentityProviderAlias: "setup-oidc-draft",
    ...overrides,
  }} />);
}

it.each(["ROTATE_CREDENTIALS", "MAINTAIN", "PROVISION"] as const)("opens the live target after %s completes", purpose => {
  show({ purpose, status: "ACTIVATED", targetIdentityProviderAlias: "customer-provider" });

  expect(screen.getByRole("link", { name: "Open connection in Keycloak" })).toHaveAttribute("href",
    "https://keycloak.test/auth/admin/master/console/#/customer/identity-providers/oidc/customer-provider/settings");
});

it.each(["REVOKED", "EXPIRED", "FAILED"] as const)("does not link a deleted %s draft", status => {
  show({ status });

  expect(screen.queryByRole("link", { name: "Open connection in Keycloak" })).not.toBeInTheDocument();
});

it("keeps the activated create connection available in Keycloak", () => {
  show({ status: "ACTIVATED" });

  expect(screen.getByRole("link", { name: "Open connection in Keycloak" })).toHaveAttribute("href",
    "https://keycloak.test/auth/admin/master/console/#/customer/identity-providers/oidc/setup-oidc-draft/settings");
});

it("describes an issued provisioning offer as completed", () => {
  show({ purpose: "PROVISION", status: "ACTIVATED", provisioningEnabled: true });
  expect(screen.getByText(/Provisioning was set up/)).toBeVisible();
});

it.each(["CREATE", "ROTATE_CREDENTIALS", "MAINTAIN"] as const)("opens the current test draft for an in-progress %s link", purpose => {
  show({ purpose, targetIdentityProviderAlias: purpose === "CREATE" ? undefined : "customer-provider" });

  expect(screen.getByRole("link", { name: "Open connection in Keycloak" })).toHaveAttribute("href",
    "https://keycloak.test/auth/admin/master/console/#/customer/identity-providers/oidc/setup-oidc-draft/settings");
});

it.each(["ROTATE_CREDENTIALS", "MAINTAIN"] as const)("does not fall back to a deleted draft when a completed %s target is unavailable", purpose => {
  show({ purpose, status: "ACTIVATED" });

  expect(screen.queryByRole("link", { name: "Open connection in Keycloak" })).not.toBeInTheDocument();
});
