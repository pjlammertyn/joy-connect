// SPDX-License-Identifier: MPL-2.0

import type { SelectOption } from "../../../packages/core/src/index.js";

export const STORAGE_PRESET_INFO: Record<string, { label: string; summary: string }> = {
  production: {
    label: "Production — Raw, encoded, sent & response payloads",
    summary:
      "Stores raw, encoded, sent, and response payloads along with metadata. Recommended balance of auditability, reprocessing, and disk usage.",
  },
  development: {
    label: "Development — All message stages (full debugging)",
    summary:
      "Stores every message stage (raw, processed raw, transformed, encoded, sent, response, response transformed) plus metadata. Best for debugging; highest storage usage.",
  },
  "metadata-only": {
    label: "Metadata Only — Metadata & statuses only (no payloads)",
    summary:
      "Stores only message metadata, statuses, and error traces without message payloads (PHI). Lowest footprint while keeping search and statistics.",
  },
  disabled: {
    label: "Disabled — No message storage (max throughput)",
    summary:
      "Disables message log persistence altogether. Maximum throughput, but messages cannot be inspected or reprocessed.",
  },
};

export const STORAGE_PRESET_OPTIONS: SelectOption[] = Object.entries(STORAGE_PRESET_INFO).map(
  ([value, info]) => ({
    value,
    label: info.label,
  }),
);

export function getStoragePresetSummary(preset?: string): string {
  return (preset && STORAGE_PRESET_INFO[preset]?.summary) || STORAGE_PRESET_INFO.production!.summary;
}

export const INITIAL_STATE_OPTIONS: SelectOption[] = [
  { value: "started", label: "Started" },
  { value: "stopped", label: "Stopped" },
];
