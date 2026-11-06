import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it } from "vitest";
import { TestDetails } from "./ProbeDetails";
import type { ProbeDetails } from "./api";

let root: Root, container: HTMLDivElement;
const now = 1_800_000_000;
const details: ProbeDetails = { run: 1, recordedAt: now, userId: "person-123", identitySource: "OIDC subject (sub)",
  verdict: "STABLE_LIKELY", sources: [{ label: "ID token claims", claims: [
    { name: "email", valueJson: '"person@example.test"' }, { name: "roles", valueJson: '["editor", "reader"]' },
    { name: "client_secret", valueJson: '"[redacted]"' }, { name: "employeeId", valueJson: "9223372036854775807" },
  ] }], truncated: false };
beforeEach(() => { container = document.createElement("div"); document.body.append(container); root = createRoot(container); });
afterEach(async () => { await act(async () => root.unmount()); container.remove(); });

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
