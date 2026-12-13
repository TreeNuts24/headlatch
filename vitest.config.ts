import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  test: {
    environment: "node",
    include: ["src/lib/headlatch.test.ts", "src/lib/headlatch.more.test.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "json-summary"],
      include: [
        "src/lib/ssrf.ts",
        "src/lib/headers-parse.ts",
        "src/lib/csp.ts",
        "src/lib/cookies.ts",
        "src/lib/cors.ts",
        "src/lib/rubric.ts",
        "src/lib/fixes.ts",
        "src/lib/compare.ts",
        "src/lib/report.ts",
        "src/lib/history.ts",
        "src/lib/samples.ts",
        "src/lib/live-scan.ts",
      ],
      thresholds: {
        lines: 90,
        statements: 90,
        functions: 85,
        branches: 75,
      },
    },
  },
});
