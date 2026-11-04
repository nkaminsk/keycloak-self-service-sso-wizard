import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { CreatedLinkModal } from "./CreatedLinkModal";
import { LinkDetail } from "./LinkDetail";
import type { SetupLink } from "./types";

afterEach(cleanup);
const link: SetupLink = {
  id: "shared",
  organizationIds: ["a", "b"],
  status: "ACTIVE",
  allowedProviderTypes: ["oidc"],
  createdAt: 1,
  expiresAt: 2,
};
const organizations = [
  { id: "a", name: "Acme", domains: [] },
  { id: "b", name: "Beta", domains: [] },
];

it.each(["confirmation", "details"])(
  "shows every organization instead of realm scope in shared link %s",
  (view) => {
    render(
      view === "confirmation" ? (
        <CreatedLinkModal link={link} organizations={organizations} onClose={() => {}} />
      ) : (
        <LinkDetail
          link={link}
          organizations={organizations}
          realm="demo"
          serverBaseUrl="https://keycloak.example"
        />
      ),
    );
    expect(screen.getByText("Acme, Beta")).toBeInTheDocument();
    expect(screen.queryByText(/Realm \(no organization\)/)).not.toBeInTheDocument();
  },
);
