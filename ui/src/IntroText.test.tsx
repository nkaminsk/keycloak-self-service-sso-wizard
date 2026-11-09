import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { IntroText } from "./IntroText";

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

it("splits paragraphs on blank lines and links only https addresses", async () => {
  await act(async () => root.render(<IntroText text={"Welcome to Acme.\n\nHelp: https://acme.example/help. Not http://plain.example or javascript:alert(1)"} />));
  const paragraphs = host.querySelectorAll("p");
  expect(paragraphs).toHaveLength(2);
  expect(paragraphs[0].textContent).toBe("Welcome to Acme.");
  const links = host.querySelectorAll("a");
  expect(links).toHaveLength(1);
  expect(links[0].getAttribute("href")).toBe("https://acme.example/help");
  expect(links[0].getAttribute("rel")).toBe("noopener noreferrer");
  expect(links[0].getAttribute("target")).toBe("_blank");
  expect(paragraphs[1].textContent).toContain("javascript:alert(1)");
});

it("renders markup as text, never as HTML", async () => {
  await act(async () => root.render(<IntroText text={"<b>bold</b> & <img src=x onerror=alert(1)>"} />));
  expect(host.querySelector("b, img")).toBeNull();
  expect(host.textContent).toContain("<b>bold</b>");
});

it("renders nothing without text", async () => {
  await act(async () => root.render(<IntroText text={undefined} />));
  expect(host.innerHTML).toBe("");
});
