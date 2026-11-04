import { expect, it } from "vitest";
import { completionOriginsError, completionUrlError, plainText, webhookUrlError } from "./ownerValidation";

it("normalizes default HTTPS ports for completion origin matching", () => {
  expect(completionUrlError("https://APP.example.com:443/help", ["https://app.example.com"])).toBeUndefined();
  expect(completionOriginsError("https://app.example.com:443/\nhttps://help.example.com")).toBeUndefined();
});
it.each(["https://example.com/help?", "https://example.com/#", "https://user@example.com/help", "https://example.com/a/../b", "https://example.com/%0A", "http://localhost/help"])("rejects malformed completion URL %s", value => { expect(completionUrlError(value)).toBeDefined(); });
it("accepts advertised development HTTP webhook origins and preserves explicit webhook ports", () => {
  expect(webhookUrlError("http://localhost:8080/events", ["http://localhost:8080"])).toBeUndefined();
  expect(webhookUrlError("https://hooks.example:443/events", ["https://hooks.example:443"])).toBeUndefined();
  expect(webhookUrlError("https://hooks.example:443/events", ["https://hooks.example"])).toBeDefined();
});
it.each(["https://hooks.example", "https://hooks.example/events?secret=x", "https://hooks.example/events#", "https://user@hooks.example/events", "ftp://hooks.example/events"])("rejects malformed webhook %s", value => { expect(webhookUrlError(value, ["https://hooks.example"])).toBeDefined(); });
it("allows custom source URIs and friendly names but excludes markup, controls and overlong text", () => {
  expect(plainText("http://schemas.example/first-name", 256)).toBe(true);
  expect(plainText("Given name", 256)).toBe(true);
  expect(plainText("<Email>", 256)).toBe(false);
  expect(plainText("Email" + String.fromCharCode(0), 256)).toBe(false);
  expect(plainText("a".repeat(257), 256)).toBe(false);
});

it.each(["https://@example.com/help", "https://example.com/%zz", "https://" + String.fromCharCode(233) + "xample.com/help"])("rejects completion URLs Java URI cannot accept: %s", value => { expect(completionUrlError(value)).toBeDefined(); });
it("rejects malformed webhook percent escapes before a request", () => { expect(webhookUrlError("https://hooks.example/%zz", ["https://hooks.example"])).toBeDefined(); });
