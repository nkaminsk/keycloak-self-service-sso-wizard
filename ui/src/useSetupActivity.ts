import { useEffect } from "react";
import { SetupApiError } from "./api";

export function useSetupActivity(
  client: { keepAlive?: () => Promise<void> }, enabled: boolean, onExpired: (message: string) => void,
) {
  useEffect(() => {
    if (!enabled || !client.keepAlive) return;
    let disposed = false, pending = false, lastAttempt = -Infinity;
    const activity = () => {
      if (pending || Date.now() - lastAttempt < 15_000) return;
      lastAttempt = Date.now(); pending = true;
      client.keepAlive!().catch((error: unknown) => {
        if (!disposed && error instanceof SetupApiError && (error.status === 404 || error.status === 410)) {
          onExpired("This setup session ended. Reopen your original invitation if setup is unfinished. Completed links cannot be reused.");
        }
      }).finally(() => { pending = false; });
    };
    const events = ["pointerdown", "click", "keydown", "input", "wheel"] as const;
    for (const event of events) window.addEventListener(event, activity, { passive: true });
    activity();
    return () => {
      disposed = true;
      for (const event of events) window.removeEventListener(event, activity);
    };
  }, [client, enabled, onExpired]);
}
