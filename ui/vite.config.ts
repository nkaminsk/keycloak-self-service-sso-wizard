import react from "@vitejs/plugin-react-swc";
import { defineConfig } from "vitest/config";

// The setup wizard is packaged inside the idp-self-service-setup extension JAR and served directly by its
// SetupAppResource (no theme / FreeMarker / importmap). It is therefore built as a fully self-contained SPA:
// React is bundled, asset references are relative (base "./"), and the build emits index.html. The output goes
// straight into the extension module's resources so `mvn package` of the extension picks it up.
const outDir = "../src/main/resources/idp-setup-ui";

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
    port: 5174,
  },
  test: {
    environment: "jsdom",
    restoreMocks: true,
  },
  plugins: [react()],
});
