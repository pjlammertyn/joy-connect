// SPDX-License-Identifier: MPL-2.0

import type {
  Edge,
  EdgeScriptStep,
  FlowsNode,
  ScriptSpec,
} from "../../../packages/core/src/index.js";

export type EdgeStepKind = "filter" | "transformer";

export interface EditableEdgeStep {
  id: string;
  name: string;
  enabled: boolean;
  operator: "AND" | "OR";
  language: string;
  script: string;
}

let stepSeq = 0;

export function nextEdgeStepId(kind: EdgeStepKind): string {
  stepSeq += 1;
  return `${kind}-${Date.now().toString(36)}-${stepSeq}`;
}

export function defaultEdgeStepStub(kind: EdgeStepKind, language: "lua" | "js" = "lua"): string {
  if (language === "js") {
    if (kind === "filter") {
      return `function filter(msg, ctx) {\n  return true;\n}`;
    }
    return `function transform(msg, ctx) {\n  ctx.log.info("transforming message");\n  return msg;\n}`;
  }
  if (kind === "filter") {
    return `function filter(msg, ctx)\n  return true\nend`;
  }
  return `function transform(msg, ctx)\n  ctx.log:info("transforming message")\n  return msg\nend`;
}

export function extractEdgeSteps(
  edge: Edge | undefined,
  dstNode: FlowsNode | undefined,
  kind: EdgeStepKind,
): EditableEdgeStep[] {
  if (kind === "filter") {
    if (edge?.filters && edge.filters.length > 0) {
      return edge.filters.map((s) => ({
        id: s.id || nextEdgeStepId(kind),
        name: s.name ?? "",
        enabled: s.enabled !== false,
        operator: (s.operator ?? "").toUpperCase() === "OR" ? "OR" : "AND",
        language: s.language ?? "",
        script: s.script ?? "",
      }));
    }
    const legacy = edge?.filter ?? dstNode?.filter;
    if (legacy?.script?.trim()) {
      return [
        {
          id: nextEdgeStepId(kind),
          name: "",
          enabled: true,
          operator: "AND",
          language: legacy.language ?? "",
          script: legacy.script,
        },
      ];
    }
    return [];
  }

  if (edge?.transformers && edge.transformers.length > 0) {
    return edge.transformers.map((s) => ({
      id: s.id || nextEdgeStepId(kind),
      name: s.name ?? "",
      enabled: s.enabled !== false,
      operator: "AND",
      language: s.language ?? "",
      script: s.script ?? "",
    }));
  }
  const legacy = edge?.transformer ?? dstNode?.transformer;
  if (legacy?.script?.trim()) {
    return [
      {
        id: nextEdgeStepId(kind),
        name: "",
        enabled: true,
        operator: "AND",
        language: legacy.language ?? "",
        script: legacy.script,
      },
    ];
  }
  return [];
}

export function serializeEdgeSteps(
  steps: readonly EditableEdgeStep[],
  kind: EdgeStepKind,
): { single?: ScriptSpec; list?: EdgeScriptStep[] } {
  const nonEmpty = steps.filter((s) => s.script.trim() !== "");
  if (nonEmpty.length === 0) {
    return { single: undefined, list: undefined };
  }
  if (nonEmpty.length === 1) {
    const only = nonEmpty[0]!;
    const isSimple =
      only.enabled === true &&
      only.name.trim() === "" &&
      (kind === "transformer" || only.operator === "AND");
    if (isSimple) {
      const single: ScriptSpec = { script: only.script };
      if (only.language) single.language = only.language;
      return {
        single,
        list: undefined,
      };
    }
  }
  return {
    single: undefined,
    list: nonEmpty.map((s, idx) => {
      const out: EdgeScriptStep = {
        script: s.script,
      };
      if (s.language) out.language = s.language;
      if (s.id) out.id = s.id;
      const trimmedName = s.name.trim();
      if (trimmedName) out.name = trimmedName;
      if (!s.enabled) out.enabled = false;
      if (kind === "filter" && idx > 0) {
        out.operator = s.operator === "OR" ? "OR" : "AND";
      }
      return out;
    }),
  };
}

export function addEdgeStep(
  steps: readonly EditableEdgeStep[],
  kind: EdgeStepKind,
  script?: string,
  language = "",
  effectiveLanguage: "lua" | "js" = "lua",
): { steps: EditableEdgeStep[]; selectedIdx: number } {
  const stubLang: "lua" | "js" = language
    ? language === "js" || language === "javascript"
      ? "js"
      : "lua"
    : effectiveLanguage;
  const next: EditableEdgeStep = {
    id: nextEdgeStepId(kind),
    name: "",
    enabled: true,
    operator: "AND",
    language,
    script: script ?? defaultEdgeStepStub(kind, stubLang),
  };
  const updated = [...steps, next];
  return { steps: updated, selectedIdx: updated.length - 1 };
}

export function moveEdgeStep(
  steps: readonly EditableEdgeStep[],
  index: number,
  delta: -1 | 1,
): { steps: EditableEdgeStep[]; selectedIdx: number } {
  const target = index + delta;
  if (index < 0 || index >= steps.length || target < 0 || target >= steps.length) {
    return { steps: [...steps], selectedIdx: index };
  }
  const updated = [...steps];
  const tmp = updated[index]!;
  updated[index] = updated[target]!;
  updated[target] = tmp;
  return { steps: updated, selectedIdx: target };
}

export function removeEdgeStep(
  steps: readonly EditableEdgeStep[],
  index: number,
): { steps: EditableEdgeStep[]; selectedIdx: number } {
  if (index < 0 || index >= steps.length) {
    return { steps: [...steps], selectedIdx: Math.max(0, steps.length - 1) };
  }
  const updated = steps.filter((_, i) => i !== index);
  const selectedIdx = updated.length === 0 ? 0 : Math.min(index, updated.length - 1);
  return { steps: updated, selectedIdx };
}

export function countActiveEdgeSteps(steps: readonly EditableEdgeStep[]): number {
  let n = 0;
  for (const s of steps) {
    if (s.enabled && s.script.trim() !== "") n += 1;
  }
  return n;
}
