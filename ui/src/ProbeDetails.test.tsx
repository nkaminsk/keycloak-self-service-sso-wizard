import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TestDetails } from "./ProbeDetails";
import type { ProbeDetails } from "./api";

let root: Root, container: HTMLDivElement;
const now = 1_800_000_000;
const details: ProbeDetails = { run: 1, recordedAt: now, userId: "person-123", identitySource: "OIDC subject (sub)",
  verdict: "STABLE_LIKELY", sources: [{ label: "ID token claims", claims: [
    { name: "email", valueJson: '"person@example.test"' }, { name: "roles", valueJson: '["editor", "reader"]' },
    { name: "client_secret", valueJson: '"[redacted]"' }, { name: "employeeId", valueJson: "9223372036854775807" },
  ] }], truncated: false };
beforeEach(() => { vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); container = document.createElement("div"); document.body.append(container); root = createRoot(container); });
afterEach(async () => { await act(async () => root.unmount()); container.remove(); vi.unstubAllGlobals(); });

it("copies the displayed response as typed JSON without rounding large claim values", async () => {
  let copied = "";
  vi.stubGlobal("navigator", { clipboard: { writeText: async (value: string) => { copied = value; } } });
  await act(async () => root.render(<TestDetails details={details} now={now} />));
  const copy = container.querySelector<HTMLButtonElement>("button");
  expect(copy).not.toBeNull();
  await act(async () => copy!.click());
  expect(copied).toContain('"value": 9223372036854775807');
  expect(JSON.parse(copied)).toMatchObject({ run: 1, userId: "person-123", sources: [{ label: "ID token claims", claims: [
    { name: "email", value: "person@example.test" }, { name: "roles", value: ["editor", "reader"] },
    { name: "client_secret", value: "[redacted]" }, { name: "employeeId" },
  ] }] });
  expect(container.querySelector('[role="status"]')?.textContent).toContain("JSON copied");
  await act(async () => root.render(<TestDetails details={details} now={now + 900} />));
  expect(container.querySelector("button")).toBeNull();
});

it("explains clipboard denial and allows another attempt without exposing extra data", async () => {
  vi.stubGlobal("navigator", { clipboard: { writeText: async () => { throw new Error("denied"); } } });
  await act(async () => root.render(<TestDetails details={details} now={now} />));
  await act(async () => container.querySelector<HTMLButtonElement>("button")!.click());
  expect(container.querySelector('[role="status"]')?.textContent).toContain("Could not copy");
  expect(container.querySelector<HTMLButtonElement>("button")!.disabled).toBe(false);
  await act(async () => root.render(<TestDetails now={now} noResponse />));
  expect(container.querySelector("button")).toBeNull();
});

it("does not show a late copy confirmation under a newer test response", async () => {
  let finish!: () => void;
  vi.stubGlobal("navigator", { clipboard: { writeText: () => new Promise<void>(resolve => { finish = resolve; }) } });
  await act(async () => root.render(<TestDetails details={details} now={now} />));
  await act(async () => container.querySelector<HTMLButtonElement>("button")!.click());
  expect(container.querySelector<HTMLButtonElement>("button")!.disabled).toBe(true);
  await act(async () => root.render(<TestDetails details={{ ...details, recordedAt: now + 1 }} now={now + 1} />));
  await act(async () => finish());
  expect(container.querySelector('[role="status"]')?.textContent).toBe("");
  expect(container.querySelector<HTMLButtonElement>("button")!.disabled).toBe(false);
});

it("offers collapsed details on success with actual claim values and their types", async () => {
  await act(async () => root.render(<TestDetails details={details} now={now} />));
  expect(container.querySelector("details")?.open).toBe(false);
  expect(container.textContent).toContain("person-123"); expect(container.textContent).toContain("OIDC subject (sub)");
  expect(container.textContent).toContain("person@example.test"); expect(container.textContent).toContain('["editor", "reader"]');
  expect(container.textContent).toContain("[redacted]"); expect(container.textContent).toContain("9223372036854775807");
});
it("opens details for failed validation and identifies truncated previews", async () => {
  await act(async () => root.render(<TestDetails details={{ ...details, verdict: "SUSPECT", messageCode: "required_claims_missing", truncated: true }} now={now} />));
  expect(container.querySelector("details")?.open).toBe(true);
  expect(container.textContent).toContain("Response preview truncated");
  expect(container.textContent).toContain("person@example.test");
});
it("renders provider-controlled markup as text", async () => {
  await act(async () => root.render(<TestDetails details={{ ...details, sources: [{ label: "SAML attributes", claims: [
    { name: '<img src=x onerror="alert(1)">', friendlyName: "Work email", valueJson: '"<script>alert(1)</script>"' },
  ] }] }} now={now} />));
  expect(container.querySelector("script, img")).toBeNull();
  expect(container.textContent).toContain("<script>alert(1)</script>"); expect(container.textContent).toContain("Work email");
});
it("removes values from the rendered view at the fifteen-minute boundary", async () => {
  await act(async () => root.render(<TestDetails details={details} now={now + 900} />));
  expect(container.textContent).toContain("Test details expired");
  expect(container.textContent).not.toContain("person@example.test"); expect(container.textContent).not.toContain("person-123");
});
it("distinguishes no verified response from an older test without stored details", async () => {
  await act(async () => root.render(<TestDetails now={now} noResponse />));
  expect(container.textContent).toContain("No verified response was received for this attempt");
  await act(async () => root.render(<TestDetails now={now} />));
  expect(container.textContent).toContain("No details were retained for this test");
});
