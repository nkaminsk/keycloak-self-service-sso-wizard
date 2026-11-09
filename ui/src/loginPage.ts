import type { SetupContext } from "./api";

/** The issuer's login-page choice for a new connection, as the customer sees it. */
export function loginPageSummary(context: Pick<SetupContext, "showOnLoginPage" | "connectionDisplayName" | "organizationScoped">): string {
  if (!context.showOnLoginPage) return "Hidden from the login page.";
  const name = context.connectionDisplayName ? ` as \u201c${context.connectionDisplayName}\u201d` : "";
  return context.organizationScoped
    ? `Shown${name} when Keycloak knows the organization.`
    : `Shown on the login page${name}.`;
}
