import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SetupApiError } from "./api";
import { useSetupActivity } from "./useSetupActivity";

let root: Root;
let container: HTMLDivElement;
beforeEach(() => {
  vi.useFakeTimers();
  container = document.createElement("div"); document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount()); container.remove(); vi.useRealTimers();
});
function Activity({ client, enabled = true, onExpired }: {
  client: { keepAlive: () => Promise<void> }; enabled?: boolean; onExpired: (message: string) => void;
}) {
  useSetupActivity(client, enabled, onExpired);
  return <p>Setup</p>;
}
it("renews on opening and throttled interaction, never from elapsed time or background rerenders", async () => {
  const client = { keepAlive: vi.fn().mockResolvedValue(undefined) }, expired = vi.fn();
  await act(async () => root.render(<Activity client={client} onExpired={expired} />));
  expect(client.keepAlive).toHaveBeenCalledTimes(1);
  await act(async () => vi.advanceTimersByTime(31 * 60_000));
  await act(async () => root.render(<Activity client={client} onExpired={expired} />));
  expect(client.keepAlive).toHaveBeenCalledTimes(1);
  await act(async () => window.dispatchEvent(new KeyboardEvent("keydown", { key: "a" })));
  expect(client.keepAlive).toHaveBeenCalledTimes(2);
  await act(async () => window.dispatchEvent(new Event("pointerdown")));
  expect(client.keepAlive).toHaveBeenCalledTimes(2);
  await act(async () => vi.advanceTimersByTime(16_000));
  await act(async () => window.dispatchEvent(new MouseEvent("click")));
  expect(client.keepAlive).toHaveBeenCalledTimes(3);
});
it("stops listening when disabled and gives restart guidance for an ended session", async () => {
  const client = { keepAlive: vi.fn().mockRejectedValue(new SetupApiError("Unavailable", 404)) }, expired = vi.fn();
  await act(async () => root.render(<Activity client={client} enabled={false} onExpired={expired} />));
  expect(client.keepAlive).not.toHaveBeenCalled();
  await act(async () => root.render(<Activity client={client} onExpired={expired} />));
  expect(expired).toHaveBeenCalledWith(expect.stringMatching(/original invitation if setup is unfinished/i));
  expect(expired).toHaveBeenCalledWith(expect.stringContaining("Completed links cannot be reused"));
  await act(async () => root.render(<Activity client={client} enabled={false} onExpired={expired} />));
  await act(async () => vi.advanceTimersByTime(16_000));
  await act(async () => window.dispatchEvent(new Event("pointerdown")));
  expect(client.keepAlive).toHaveBeenCalledTimes(1);
});
it("preserves the form after a temporary failure and retries on later activity", async () => {
  const client = { keepAlive: vi.fn().mockRejectedValueOnce(new SetupApiError("Unavailable", 503)).mockResolvedValue(undefined) }, expired = vi.fn();
  await act(async () => root.render(<Activity client={client} onExpired={expired} />));
  expect(expired).not.toHaveBeenCalled();
  await act(async () => vi.advanceTimersByTime(16_000));
  await act(async () => window.dispatchEvent(new Event("pointerdown")));
  expect(client.keepAlive).toHaveBeenCalledTimes(2);
  expect(expired).not.toHaveBeenCalled();
});
