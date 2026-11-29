import react from "@vitejs/plugin-react-swc";
import { defineConfig } from "vitest/config";

// SetupAppResource serves the admin panel and setup wizard from the extension JAR.
// React and keycloak-js are bundled, asset references are relative (base "./"), and the build emits index.html.
// The output goes straight into the extension module's resources so `mvn package` picks it up.
const outDir = "../src/main/resources/idp-setup-admin-ui";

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
