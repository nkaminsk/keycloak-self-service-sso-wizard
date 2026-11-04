import "@patternfly/patternfly/patternfly-addons.css";
import "@patternfly/react-core/dist/styles/base.css";
import "../../shared-ui/theme.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { AdminGuide } from "./AdminGuide";

const container = document.getElementById("app");
document.body.classList.add("sso-theme");

if (container) {
  createRoot(container).render(
    <StrictMode>
      {new URLSearchParams(window.location.search).get("guide") === "1" ? <AdminGuide /> : <App />}
    </StrictMode>,
  );
}
