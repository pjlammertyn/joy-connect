// SPDX-License-Identifier: MPL-2.0

import { defineConfig } from "vitest/config";

export default defineConfig({
  oxc: {
    target: "es2022",
    decorator: {
      legacy: true,
    },
    assumptions: {
      setPublicClassFields: true,
    },
    typescript: {
      removeClassFieldsWithoutInitializer: true,
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./test-setup.ts"],
    include: [
      "packages/**/*.test.ts",
      "designer/**/*.test.ts",
      "viewer/**/*.test.ts",
      "scripts/**/*.test.ts",
    ],
    coverage: {
      provider: "v8",
      reporter: ["text", "json-summary", "lcov"],
      reportsDirectory: "./coverage",
      include: [
        "packages/core/src/**/*.ts",
        "designer/src/**/*.ts",
        "viewer/src/**/*.ts",
      ],
      exclude: [
        "**/*.test.ts",
        "packages/core/src/api/generated.ts",
        "packages/core/src/components/gallery.ts",
      ],
      thresholds: {
        "packages/core/src/api/client.ts": {
          statements: 50,
          lines: 55,
          functions: 50,
          branches: 45,
        },
        "packages/core/src/api/events.ts": {
          statements: 75,
          lines: 80,
          functions: 85,
          branches: 55,
        },
        "packages/core/src/auth/redirect.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 95,
        },
        "packages/core/src/flows/canvas-layout.ts": {
          statements: 85,
          lines: 95,
          functions: 95,
          branches: 65,
        },
        "packages/core/src/flows/jc-flow-core.ts": {
          statements: 85,
          lines: 85,
          functions: 80,
          branches: 65,
        },
        "packages/core/src/flows/outline.ts": {
          statements: 85,
          lines: 85,
          functions: 80,
          branches: 75,
        },
        "packages/core/src/flows/rule-compiler.ts": {
          statements: 70,
          lines: 80,
          functions: 95,
          branches: 60,
        },
        "packages/core/src/hl7/hl7-parser.ts": {
          statements: 85,
          lines: 85,
          functions: 85,
          branches: 70,
        },
        "packages/core/src/i18n/i18n.ts": {
          statements: 75,
          lines: 70,
          functions: 75,
          branches: 55,
        },
        "packages/core/src/router/router.ts": {
          statements: 80,
          lines: 80,
          functions: 65,
          branches: 80,
        },
        "packages/core/src/shortcuts/shortcuts.ts": {
          statements: 75,
          lines: 85,
          functions: 70,
          branches: 60,
        },
        "packages/core/src/stores/session.ts": {
          statements: 50,
          lines: 50,
          functions: 65,
          branches: 20,
        },
        "packages/core/src/stores/flows.ts": {
          statements: 40,
          lines: 40,
          functions: 45,
          branches: 35,
        },
        "packages/core/src/stores/toasts.ts": {
          statements: 75,
          lines: 80,
          functions: 75,
          branches: 70,
        },
        "packages/core/src/stores/theme.ts": {
          statements: 90,
          lines: 95,
          functions: 95,
          branches: 75,
        },
        "packages/core/src/components/jc-dialog.ts": {
          statements: 85,
          lines: 90,
          functions: 95,
          branches: 80,
        },
        "packages/core/src/components/jc-tabs.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 85,
        },
        "packages/core/src/components/jc-schema-form.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 75,
        },
        "packages/core/src/components/jc-can.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 80,
        },
        "packages/core/src/components/jc-toast.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 70,
        },
        "packages/core/src/components/jc-hl7-viewer.ts": {
          statements: 80,
          lines: 85,
          functions: 70,
          branches: 75,
        },
        "designer/src/views/dag-debug-helper.ts": {
          statements: 95,
          lines: 95,
          functions: 95,
          branches: 80,
        },
        "designer/src/components/jc-rule-builder.ts": {
          statements: 75,
          lines: 70,
          functions: 65,
          branches: 75,
        },
        "viewer/src/views/viewer-dashboard-view.ts": {
          statements: 85,
          lines: 90,
          functions: 85,
          branches: 65,
        },
      },
    },
  },
});
