import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { ContextHelp } from "./ContextHelp";

it("supports click pinning, Escape, focus, outside dismissal and never submits its form", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host);
  const root = createRoot(host); let submissions = 0;
  try {
    await act(async () => root.render(<form onSubmit={event => { event.preventDefault(); submissions++; }}>
      <ContextHelp label="test setting">Supplemental explanation</ContextHelp><input aria-label="Next field" />
    </form>));
    const button = host.querySelector<HTMLButtonElement>("button")!;
    const content = () => host.querySelector('[role="tooltip"]');
    await act(async () => button.click());
    expect(content()?.textContent).toBe("Supplemental explanation");
    await act(async () => button.dispatchEvent(new MouseEvent("mouseout", { bubbles: true })));
    expect(content()).not.toBeNull();
    await act(async () => document.body.dispatchEvent(new Event("pointerdown", { bubbles: true })));
    expect(content()).toBeNull();
    await act(async () => button.focus());
    expect(content()?.id).toBe(button.getAttribute("aria-describedby"));
    await act(async () => button.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
    expect(content()).toBeNull();
    expect(document.activeElement).toBe(button);
    await act(async () => button.click());
    expect(content()).not.toBeNull();
    await act(async () => host.querySelector("input")!.focus());
    expect(content()).toBeNull();
    expect(submissions).toBe(0);
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});


it("keeps help text inside the viewport when its trigger is near an edge", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<ContextHelp label="edge setting">Keep this text readable</ContextHelp>));
    const button = host.querySelector<HTMLButtonElement>("button")!;
    vi.spyOn(button, "getBoundingClientRect").mockReturnValue({ left: window.innerWidth - 25, right: window.innerWidth,
      top: 100, bottom: 140, width: 25, height: 40, x: window.innerWidth - 25, y: 100, toJSON: () => ({}) });
    await act(async () => button.click());
    const help = host.querySelector<HTMLElement>('[role="tooltip"]')!;
    expect(parseFloat(help.style.left)).toBeGreaterThanOrEqual(16);
    expect(parseFloat(help.style.left) + parseFloat(help.style.width)).toBeLessThanOrEqual(window.innerWidth - 16);
  } finally { await act(async () => root.unmount()); host.remove(); vi.restoreAllMocks(); vi.unstubAllGlobals(); }
});


it("closes hover help with Escape while keyboard focus stays elsewhere", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<ContextHelp label="hover setting">Extra context</ContextHelp>));
    await act(async () => host.querySelector("button")!.dispatchEvent(new MouseEvent("mouseover", { bubbles: true })));
    expect(host.querySelector('[role="tooltip"]')).not.toBeNull();
    await act(async () => document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
    expect(host.querySelector('[role="tooltip"]')).toBeNull();
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});
