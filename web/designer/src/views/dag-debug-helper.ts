// SPDX-License-Identifier: MPL-2.0

import type {
  BreakpointTarget,
  Definition,
  FlowsNode,
  LibraryRecord,
  ScriptSpec,
} from "../../../packages/core/src/index.js";
import { resolveScriptLanguage } from "./flow-settings-options.js";

export interface DagScriptTarget {
  key: string;
  label: string;
  scope: "flow" | "node" | "edge" | "library";
  nodeId: string;
  edgeFrom?: string;
  edgeTo?: string;
  role: string;
  scriptKind: string;
  language: "lua" | "js";
  readonly: boolean;
  code: string;
}

export function targetKey(scope: "flow" | "node" | "edge" | "library", nodeId: string, role: string): string {
  if (scope === "node") return `node:${nodeId}:${role}`;
  if (scope === "edge") return `edge:${nodeId}:${role}`;
  if (scope === "library") return `library:${role}`;
  return `flow:${role}`;
}

export function parseTargetKey(key: string): {
  scope: "flow" | "node" | "edge" | "library";
  nodeId: string;
  edgeFrom: string;
  edgeTo: string;
  role: string;
} {
  if (key.startsWith("node:")) {
    const rest = key.slice("node:".length);
    const sep = rest.indexOf(":");
    if (sep >= 0) {
      return { scope: "node", nodeId: rest.slice(0, sep), edgeFrom: "", edgeTo: "", role: rest.slice(sep + 1) };
    }
  }
  if (key.startsWith("edge:")) {
    const rest = key.slice("edge:".length);
    const sep = rest.indexOf(":");
    if (sep >= 0) {
      const pair = rest.slice(0, sep);
      const role = rest.slice(sep + 1);
      const arrow = pair.indexOf("->");
      if (arrow >= 0) {
        return {
          scope: "edge",
          nodeId: pair,
          edgeFrom: pair.slice(0, arrow),
          edgeTo: pair.slice(arrow + 2),
          role,
        };
      }
    }
  }
  if (key.startsWith("library:")) {
    return { scope: "library", nodeId: "", edgeFrom: "", edgeTo: "", role: key.slice("library:".length) };
  }
  return {
    scope: "flow",
    nodeId: "",
    edgeFrom: "",
    edgeTo: "",
    role: key.startsWith("flow:") ? key.slice("flow:".length) : key,
  };
}

export function defaultScriptStub(role: string, language: "lua" | "js" = "lua"): string {
  if (language === "js") {
    switch (role) {
      case "filter":
        return `function filter(msg, ctx) {\n  return true;\n}`;
      case "response_transformer":
        return `function transform_response(resp, ctx) {\n  return "SENT";\n}`;
      case "preprocess":
        return `function preprocess(raw, ctx) {\n  return raw;\n}`;
      case "postprocess":
        return `function postprocess(ctx) {\n}`;
      case "on_deploy":
        return `function on_deploy(ctx) {\n}`;
      case "on_undeploy":
        return `function on_undeploy(ctx) {\n}`;
      case "source":
        return `function poll(ctx) {\n}`;
      case "dest":
        return `function send(msg, ctx) {\n  return "SENT";\n}`;
      default:
        return `function transform(msg, ctx) {\n  ctx.log.info("transforming message");\n  return msg;\n}`;
    }
  }
  switch (role) {
    case "filter":
      return `function filter(msg, ctx)\n  return true\nend`;
    case "response_transformer":
      return `function transform_response(resp, ctx)\n  return "SENT"\nend`;
    case "preprocess":
      return `function preprocess(raw, ctx)\n  return raw\nend`;
    case "postprocess":
      return `function postprocess(ctx)\nend`;
    case "on_deploy":
      return `function on_deploy(ctx)\nend`;
    case "on_undeploy":
      return `function on_undeploy(ctx)\nend`;
    case "source":
      return `function poll(ctx)\nend`;
    case "dest":
      return `function send(msg, ctx)\n  return "SENT"\nend`;
    default:
      return `function transform(msg, ctx)\n  ctx.log:info("transforming message")\n  return msg\nend`;
  }
}

export function defaultLuaStub(role: string): string {
  return defaultScriptStub(role, "lua");
}

export function listDagScriptTargets(spec: Definition, libraries: LibraryRecord[] = []): DagScriptTarget[] {
  const targets: DagScriptTarget[] = [];
  const flowLang = spec.script_language;
  const nodeById = new Map<string, FlowsNode>();
  for (const n of spec.nodes ?? []) {
    nodeById.set(n.id, n);
  }

  for (const e of spec.edges ?? []) {
    const src = nodeById.get(e.from);
    const dst = nodeById.get(e.to);
    const fromLabel = src?.name || src?.type || e.from;
    const toLabel = dst?.name || dst?.type || e.to;
    const pair = `${e.from}->${e.to}`;
    if (e.transformers && e.transformers.length > 0) {
      e.transformers.forEach((step, idx) => {
        const suffix = step.name?.trim() ? ` (${step.name.trim()})` : "";
        const dis = step.enabled === false ? " [disabled]" : "";
        const role = `transformer:${idx}`;
        targets.push({
          key: targetKey("edge", pair, role),
          label: `${fromLabel} → ${toLabel} · Transformer #${idx + 1}${suffix}${dis}`,
          scope: "edge",
          nodeId: pair,
          edgeFrom: e.from,
          edgeTo: e.to,
          role,
          scriptKind: "transformer",
          language: resolveScriptLanguage(flowLang, step.language),
          readonly: false,
          code: step.script ?? "",
        });
      });
    } else {
      targets.push({
        key: targetKey("edge", pair, "transformer"),
        label: `${fromLabel} → ${toLabel} · Transformer`,
        scope: "edge",
        nodeId: pair,
        edgeFrom: e.from,
        edgeTo: e.to,
        role: "transformer",
        scriptKind: "transformer",
        language: resolveScriptLanguage(flowLang, e.transformer?.language),
        readonly: false,
        code: e.transformer?.script ?? "",
      });
    }
    if (e.filters && e.filters.length > 0) {
      e.filters.forEach((step, idx) => {
        const suffix = step.name?.trim() ? ` (${step.name.trim()})` : "";
        const dis = step.enabled === false ? " [disabled]" : "";
        const role = `filter:${idx}`;
        targets.push({
          key: targetKey("edge", pair, role),
          label: `${fromLabel} → ${toLabel} · Filter #${idx + 1}${suffix}${dis}`,
          scope: "edge",
          nodeId: pair,
          edgeFrom: e.from,
          edgeTo: e.to,
          role,
          scriptKind: "filter",
          language: resolveScriptLanguage(flowLang, step.language),
          readonly: false,
          code: step.script ?? "",
        });
      });
    } else {
      targets.push({
        key: targetKey("edge", pair, "filter"),
        label: `${fromLabel} → ${toLabel} · Filter`,
        scope: "edge",
        nodeId: pair,
        edgeFrom: e.from,
        edgeTo: e.to,
        role: "filter",
        scriptKind: "filter",
        language: resolveScriptLanguage(flowLang, e.filter?.language),
        readonly: false,
        code: e.filter?.script ?? "",
      });
    }
  }

  for (const n of spec.nodes ?? []) {
    const title = n.name ? `${n.name} (${n.id})` : n.id;
    if (n.transformer?.script?.trim()) {
      targets.push({
        key: targetKey("node", n.id, "transformer"),
        label: `${title} · Transformer (legacy)`,
        scope: "node",
        nodeId: n.id,
        role: "transformer",
        scriptKind: "transformer",
        language: resolveScriptLanguage(flowLang, n.transformer.language),
        readonly: false,
        code: n.transformer.script,
      });
    }
    if (n.filter?.script?.trim()) {
      targets.push({
        key: targetKey("node", n.id, "filter"),
        label: `${title} · Filter (legacy)`,
        scope: "node",
        nodeId: n.id,
        role: "filter",
        scriptKind: "filter",
        language: resolveScriptLanguage(flowLang, n.filter.language),
        readonly: false,
        code: n.filter.script,
      });
    }
    if (n.kind === "output") {
      targets.push({
        key: targetKey("node", n.id, "response_transformer"),
        label: `${title} · Response Transformer`,
        scope: "node",
        nodeId: n.id,
        role: "response_transformer",
        scriptKind: "response_transformer",
        language: resolveScriptLanguage(flowLang, n.response_transformer?.language),
        readonly: false,
        code: n.response_transformer?.script ?? "",
      });
    }
    if ((n.type === "script" || n.type === "script-source" || n.type === "script-dest") && (n.kind === "input" || n.kind === "output")) {
      const role = n.kind === "input" ? "source" : "dest";
      const props = (n.properties ?? {}) as Record<string, unknown>;
      const propLang = typeof props.language === "string" ? props.language : "";
      targets.push({
        key: targetKey("node", n.id, role),
        label: `${title} · Script ${role === "source" ? "poll(ctx)" : "send(msg, ctx)"}`,
        scope: "node",
        nodeId: n.id,
        role,
        scriptKind: role === "source" ? "script_source" : "script_dest",
        language: resolveScriptLanguage(flowLang, propLang),
        readonly: false,
        code: typeof props.code === "string" ? props.code : "",
      });
    }
  }

  const flowHooks: Array<{ role: keyof NonNullable<Definition["scripts"]>; label: string; kind: string }> = [
    { role: "preprocess", label: "Flow Hook · preprocess(raw, ctx)", kind: "preprocessor" },
    { role: "postprocess", label: "Flow Hook · postprocess(ctx)", kind: "postprocess" },
    { role: "on_deploy", label: "Flow Hook · on_deploy(ctx)", kind: "deploy" },
    { role: "on_undeploy", label: "Flow Hook · on_undeploy(ctx)", kind: "undeploy" },
  ];
  for (const h of flowHooks) {
    targets.push({
      key: targetKey("flow", "", h.role),
      label: h.label,
      scope: "flow",
      nodeId: "",
      role: h.role,
      scriptKind: h.kind,
      language: resolveScriptLanguage(flowLang, spec.scripts?.[h.role]?.language),
      readonly: false,
      code: spec.scripts?.[h.role]?.script ?? "",
    });
  }

  for (const lib of libraries) {
    targets.push({
      key: targetKey("library", "", lib.name),
      label: `Library · require("${lib.name}")`,
      scope: "library",
      nodeId: "",
      role: lib.name,
      scriptKind: "library",
      language: resolveScriptLanguage(undefined, lib.language),
      readonly: true,
      code: lib.code ?? "",
    });
  }

  return targets;
}

export function applyTargetCodeToDefinition(
  spec: Definition,
  targetKeyStr: string,
  code: string,
  explicitLanguage?: string,
): Definition {
  const { scope, nodeId, edgeFrom, edgeTo, role } = parseTargetKey(targetKeyStr);
  if (scope === "library") {
    return spec;
  }
  const trimmed = code.trim();
  const makeScriptSpec = (existing: ScriptSpec | undefined): ScriptSpec | undefined => {
    if (!trimmed) return undefined;
    if (explicitLanguage !== undefined) {
      return explicitLanguage ? { language: explicitLanguage, script: code } : { script: code };
    }
    if (existing !== undefined) {
      return existing.language ? { language: existing.language, script: code } : { script: code };
    }
    return { language: resolveScriptLanguage(spec.script_language), script: code };
  };

  if (scope === "edge") {
    const nextEdges = (spec.edges ?? []).map((e) => {
      if (e.from !== edgeFrom || e.to !== edgeTo) return e;
      if (role === "filter") {
        return { ...e, filter: makeScriptSpec(e.filter) };
      }
      if (role === "transformer") {
        return { ...e, transformer: makeScriptSpec(e.transformer) };
      }
      if (role.startsWith("filter:") && e.filters) {
        const idx = Number(role.slice("filter:".length));
        if (Number.isInteger(idx) && idx >= 0 && idx < e.filters.length) {
          const nextFilters = e.filters.map((st, i) => {
            if (i !== idx) return st;
            if (explicitLanguage !== undefined) {
              return { ...st, language: explicitLanguage || undefined, script: code };
            }
            return { ...st, script: code };
          });
          return { ...e, filters: nextFilters };
        }
      }
      if (role.startsWith("transformer:") && e.transformers) {
        const idx = Number(role.slice("transformer:".length));
        if (Number.isInteger(idx) && idx >= 0 && idx < e.transformers.length) {
          const nextXforms = e.transformers.map((st, i) => {
            if (i !== idx) return st;
            if (explicitLanguage !== undefined) {
              return { ...st, language: explicitLanguage || undefined, script: code };
            }
            return { ...st, script: code };
          });
          return { ...e, transformers: nextXforms };
        }
      }
      return e;
    });
    return { ...spec, edges: nextEdges };
  }

  if (scope === "flow") {
    const prevScripts = { ...(spec.scripts ?? {}) };
    if (role === "preprocess" || role === "postprocess" || role === "on_deploy" || role === "on_undeploy") {
      const nextSpec = makeScriptSpec(prevScripts[role]);
      if (nextSpec) {
        prevScripts[role] = nextSpec;
      } else {
        delete prevScripts[role];
      }
      return { ...spec, scripts: prevScripts };
    }
    return spec;
  }

  const nextNodes: FlowsNode[] = (spec.nodes ?? []).map((n) => {
    if (n.id !== nodeId) return n;
    if (role === "filter") {
      return { ...n, filter: makeScriptSpec(n.filter) };
    }
    if (role === "transformer") {
      return { ...n, transformer: makeScriptSpec(n.transformer) };
    }
    if (role === "response_transformer") {
      return { ...n, response_transformer: makeScriptSpec(n.response_transformer) };
    }
    if (role === "source" || role === "dest") {
      const nextProps: Record<string, unknown> = { ...(n.properties ?? {}), code };
      if (explicitLanguage !== undefined) {
        nextProps.language = explicitLanguage;
      }
      return { ...n, properties: nextProps };
    }
    return n;
  });
  return { ...spec, nodes: nextNodes };
}

export function flattenBreakpoints(byTarget: Record<string, BreakpointTarget[]>): BreakpointTarget[] {
  const flat: BreakpointTarget[] = [];
  for (const list of Object.values(byTarget)) {
    for (const bp of list) {
      if (bp.line > 0) flat.push(bp);
    }
  }
  return flat;
}

function isTargetPopulated(t: DagScriptTarget): boolean {
  return t.code.trim() !== "";
}

function isTargetDisabled(t: DagScriptTarget): boolean {
  return t.label.endsWith("[disabled]");
}

function isFilterRole(role: string): boolean {
  return role === "filter" || role.startsWith("filter:");
}

function isTransformerRole(role: string): boolean {
  return role === "transformer" || role.startsWith("transformer:");
}

export function pickDefaultScriptTargetForInput(
  spec: Definition,
  targets: readonly DagScriptTarget[],
  inputNodeId?: string,
): DagScriptTarget | undefined {
  if (targets.length === 0) return undefined;
  const startId = inputNodeId || (spec.nodes ?? []).find((n) => n.kind === "input")?.id || "";
  if (!startId) {
    return targets.find(isTargetPopulated) ?? targets[0];
  }

  // BFS over enabled edges starting at startId.
  const edges = (spec.edges ?? []).filter((e) => e.enabled !== false);
  const visitedNodes = new Set<string>([startId]);
  const reachableNodes: string[] = [startId];
  const seenEdges = new Set<string>();
  const reachableEdges: string[] = [];
  const queue: string[] = [startId];

  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const e of edges) {
      if (e.from !== cur) continue;
      const edgeKey = `${e.from}->${e.to}`;
      if (!seenEdges.has(edgeKey)) {
        seenEdges.add(edgeKey);
        reachableEdges.push(edgeKey);
      }
      if (!visitedNodes.has(e.to)) {
        visitedNodes.add(e.to);
        reachableNodes.push(e.to);
        queue.push(e.to);
      }
    }
  }

  const byKey = new Map<string, DagScriptTarget>();
  const byEdge = new Map<string, DagScriptTarget[]>();
  for (const t of targets) {
    byKey.set(t.key, t);
    if (t.scope === "edge") {
      const list = byEdge.get(t.nodeId) ?? [];
      list.push(t);
      byEdge.set(t.nodeId, list);
    }
  }

  // 1. Input node's own script (source, then legacy filter/transformer).
  for (const role of ["source", "filter", "transformer"]) {
    const t = byKey.get(targetKey("node", startId, role));
    if (t && isTargetPopulated(t)) return t;
  }

  // 2. Reachable edge filters and transformers in BFS order (prefer enabled populated).
  let disabledEdgeFallback: DagScriptTarget | undefined;
  for (const edgeKey of reachableEdges) {
    const edgeTargets = byEdge.get(edgeKey) ?? [];
    const filters = edgeTargets.filter((t) => isFilterRole(t.role) && isTargetPopulated(t));
    const enabledFilter = filters.find((t) => !isTargetDisabled(t));
    if (enabledFilter) return enabledFilter;
    const xforms = edgeTargets.filter((t) => isTransformerRole(t.role) && isTargetPopulated(t));
    const enabledXform = xforms.find((t) => !isTargetDisabled(t));
    if (enabledXform) return enabledXform;
    if (!disabledEdgeFallback) {
      disabledEdgeFallback = filters[0] ?? xforms[0];
    }
  }
  if (disabledEdgeFallback) return disabledEdgeFallback;

  // 3. Downstream node scripts in BFS order.
  for (const nodeId of reachableNodes.slice(1)) {
    for (const role of ["dest", "response_transformer", "filter", "transformer"]) {
      const t = byKey.get(targetKey("node", nodeId, role));
      if (t && isTargetPopulated(t)) return t;
    }
  }

  // 4. First populated flow hook.
  for (const role of ["preprocess", "postprocess", "on_deploy", "on_undeploy"]) {
    const t = byKey.get(targetKey("flow", "", role));
    if (t && isTargetPopulated(t)) return t;
  }

  // 5. First (even empty) target belonging to the input, reachable edges, or downstream nodes.
  const reachableEdgeSet = new Set(reachableEdges);
  const branchTarget = targets.find(
    (t) =>
      (t.scope === "node" && t.nodeId === startId) ||
      (t.scope === "edge" && reachableEdgeSet.has(t.nodeId)) ||
      (t.scope === "node" && visitedNodes.has(t.nodeId)),
  );
  if (branchTarget) return branchTarget;

  // 6. Final fallback.
  return targets.find(isTargetPopulated) ?? targets[0];
}
