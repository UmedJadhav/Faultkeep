import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";
export default defineConfig(({ mode }) => ({
  base: "./",
  define: {
    __COMPANION_CAPTURE_MODE__: JSON.stringify(
      mode === "test"
        ? (process.env.FAULTKEEP_COMPANION_CAPTURE_MODE ?? "auto")
        : "auto",
    ),
    __COMPANION_PROJECTIONS__:
      mode === "test" && process.env.FAULTKEEP_COMPANION_PROJECTIONS
        ? readFileSync(process.env.FAULTKEEP_COMPANION_PROJECTIONS, "utf8")
        : "null",
    __INSPECTION_ENVELOPE__:
      mode === "test" && process.env.FAULTKEEP_INSPECTION_ENVELOPE
        ? readFileSync(process.env.FAULTKEEP_INSPECTION_ENVELOPE, "utf8")
        : "null",
  },
  plugins: [react()],
  server: {
    proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: true } },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    restoreMocks: true,
  },
}));
