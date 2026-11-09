import react from "@vitejs/plugin-react-swc";
import { defineConfig } from "vitest/config";

// The admin panel is packaged inside the extension JAR and served directly by AdminConsoleAppResource (no theme
// / FreeMarker / importmap), exactly like the setup wizard. It is therefore built as a fully self-contained SPA:
// React and keycloak-js are bundled, asset references are relative (base "./"), and the build emits index.html.
// The output goes straight into the extension module's resources so `mvn package` picks it up.
const outDir = "../src/main/resources/scim-provisioning-admin-ui";

export default defineConfig({
  base: "./",
  resolve: { dedupe: ["react", "react-dom"] },
  build: {
    outDir,
    emptyOutDir: true,
    sourcemap: false,
    target: "es2022",
  },
  server: {
    port: 5175,
  },
  test: {
    environment: "jsdom",
    restoreMocks: true,
  },
  plugins: [react()],
});
