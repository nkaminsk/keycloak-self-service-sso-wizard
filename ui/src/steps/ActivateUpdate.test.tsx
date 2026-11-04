import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { ActivateStep } from "./ActivateStep";
import { emptyWizardData } from "../wizard";
import type { StepProps } from "./StepProps";

async function render(purpose: string, probeSuccessful: boolean) {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  const props = { data: emptyWizardData, errors: {}, update: vi.fn(), probeSuccessful,
    context: { purpose, organizationScoped: true } } as unknown as StepProps;
  await act(async () => root.render(<ActivateStep {...props} />));
  return { host, done: async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); } };
}

it.each(["ROTATE_CREDENTIALS", "MAINTAIN"])("%s offers no untested-risk bypass", async purpose => {
  const view = await render(purpose, false);
  try {
    expect(view.host.querySelector("#accept-untested-risk")).toBeNull();
    expect(view.host.textContent).toMatch(/successful sign-in test/i);
  } finally { await view.done(); }
});

it("create links still offer the explicit risk acknowledgement", async () => {
  const view = await render("CREATE", false);
  try {
    expect(view.host.querySelector("#accept-untested-risk")).not.toBeNull();
  } finally { await view.done(); }
});
