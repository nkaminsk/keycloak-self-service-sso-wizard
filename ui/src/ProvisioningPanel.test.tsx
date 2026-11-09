import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SetupApiError, type ProvisioningIssued } from "./api";
import { ProvisioningPanel } from "./ProvisioningPanel";

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

const issued: ProvisioningIssued = {
  connectionId: "c1",
  scimBaseUrl: "https://sso.example/realms/r/scim-provisioning/connections/c1/scim/v2",
  token: "p1.secret-token",
  expiresAt: 1_800_000_000,
};

function button(name: string): HTMLButtonElement | undefined {
  return [...host.querySelectorAll("button")].find(element => element.textContent?.trim() === name);
}

const ALL_USERS = ["delete:users", "get:groups", "get:users", "patch:users", "post:groups", "post:users", "put:users"];

async function render(enabled: boolean, onTurnOn: () => Promise<ProvisioningIssued>, scopes = ALL_USERS) {
  await act(async () => root.render(<ProvisioningPanel provisioningEnabled={enabled} scopes={scopes} onTurnOn={onTurnOn} />));
}

it("introduces optional provisioning with turn-on and skip actions", async () => {
  await render(false, vi.fn());
  expect(host.textContent).toContain("Provisioning (optional)");
  expect(host.textContent).toContain("Provisioning keeps users and groups in sync from your directory. You can skip this.");
  expect(button("Turn on provisioning")).toBeDefined();
  expect(button("Skip")).toBeDefined();
});

it("turns provisioning on once and reveals the endpoint, token and expiry", async () => {
  const onTurnOn = vi.fn().mockResolvedValue(issued);
  await render(false, onTurnOn);
  await act(async () => button("Turn on provisioning")!.click());
  expect(onTurnOn).toHaveBeenCalledTimes(1);
  expect(host.textContent).toContain(issued.scimBaseUrl);
  expect(host.textContent).toContain(issued.token);
  expect(host.textContent).toContain("Copy this token now. You won't see it again.");
  expect(host.textContent).toContain("Expires");
  expect(host.textContent).toContain("externalId");
  expect(host.textContent).toContain("Groups you push are created for this connection and can include only users it provisioned.");
  expect(button("Turn on provisioning")).toBeUndefined();
});

it("explains prior provisioning without revealing a token", async () => {
  const onTurnOn = vi.fn().mockRejectedValue(new SetupApiError("conflict", 409, undefined, "provisioning_already_enabled"));
  await render(false, onTurnOn);
  await act(async () => button("Turn on provisioning")!.click());
  expect(host.textContent).toContain("Provisioning was set up for this connection.");
  expect(host.textContent).not.toContain("p1.");
});

it("shows completion when the context reports provisioning was set up", async () => {
  await render(true, vi.fn());
  expect(host.textContent).toContain("Provisioning was set up for this connection.");
  expect(button("Turn on provisioning")).toBeUndefined();
});

it("hides itself when skipped", async () => {
  await render(false, vi.fn());
  await act(async () => button("Skip")!.click());
  expect(host.textContent).not.toContain("Provisioning (optional)");
});

it("tells the recipient to copy by hand when the clipboard is unavailable", async () => {
  vi.stubGlobal("navigator", { ...navigator, clipboard: undefined });
  await render(false, vi.fn().mockResolvedValue(issued));
  await act(async () => button("Turn on provisioning")?.click());
  await act(async () => (host.querySelector('[aria-label="Copy Token"]') as HTMLButtonElement).click());
  expect(host.textContent).toContain("Copy failed. Select the value and copy it yourself.");
});

it("explains a reached provisioning limit", async () => {
  await render(false, vi.fn().mockRejectedValue(new SetupApiError("limit", 409, "c", "provisioning_limit_reached")));
  await act(async () => button("Turn on provisioning")?.click());
  expect(host.textContent).toContain("This connection has reached its provisioning limit. Contact the person who sent this link.");
});

it("ends provisioning when the issuer withdraws an offer while the page is open", async () => {
  await render(false, vi.fn().mockRejectedValue(new SetupApiError("withdrawn", 409, undefined, "provisioning_withdrawn")));
  await act(async () => button("Turn on provisioning")?.click());
  expect(host.textContent).toContain("Provisioning offer withdrawn");
  expect(button("Turn on provisioning")).toBeUndefined();
});

it("asks for a new provisioning link when the connection has changed", async () => {
  await render(false, vi.fn().mockRejectedValue(new SetupApiError("changed", 409, undefined, "provisioning_target_changed")));
  await act(async () => button("Turn on provisioning")?.click());
  expect(host.textContent).toContain("This connection changed after the link was issued");
  expect(host.textContent).toContain("Ask the person who sent this link for a new provisioning link.");
  expect(button("Turn on provisioning")).toBeUndefined();
});

it("states exactly what the token may do", async () => {
  await render(false, vi.fn().mockResolvedValue(issued), ["get:users", "patch:users", "get:groups"]);
  await act(async () => button("Turn on provisioning")?.click());
  expect(host.textContent).toContain("This token may read and update users, and read groups.");
});
