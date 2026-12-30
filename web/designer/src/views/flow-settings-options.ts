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

export const SCRIPT_LANGUAGE_OPTIONS: SelectOption[] = [
  { value: "lua", label: "Lua (Default)" },
  { value: "js", label: "JavaScript" },
];

export const STEP_SCRIPT_LANGUAGE_OPTIONS: SelectOption[] = [
  { value: "", label: "Inherit flow default" },
  { value: "lua", label: "Lua" },
  { value: "js", label: "JavaScript" },
];

export function normalizeScriptLanguage(lang?: string): "lua" | "js" {
  const norm = (lang ?? "").trim().toLowerCase();
  if (norm === "js" || norm === "javascript") return "js";
  return "lua";
}

export function resolveScriptLanguage(flowLang?: string, overrideLang?: string): "lua" | "js" {
  if ((overrideLang ?? "").trim()) {
    return normalizeScriptLanguage(overrideLang);
  }
  return normalizeScriptLanguage(flowLang);
}
