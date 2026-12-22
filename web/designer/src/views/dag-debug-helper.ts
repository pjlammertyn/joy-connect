// SPDX-License-Identifier: MPL-2.0

import type {
  BreakpointTarget,
  Definition,
  FlowsNode,
  LibraryRecord,
} from "../../../packages/core/src/index.js";

export interface DagScriptTarget {
  key: string;
  label: string;
  scope: "flow" | "node" | "library";
  nodeId: string;
  role: string;
  scriptKind: string;
  readonly: boolean;
  code: string;
}

export function targetKey(scope: "flow" | "node" | "library", nodeId: string, role: string): string {
  if (scope === "node") return `node:${nodeId}:${role}`;
  if (scope === "library") return `library:${role}`;
  return `flow:${role}`;
}

export function parseTargetKey(key: string): { scope: "flow" | "node" | "library"; nodeId: string; role: string } {
  if (key.startsWith("node:")) {
    const rest = key.slice("node:".length);
    const sep = rest.indexOf(":");
    if (sep >= 0) {
      return { scope: "node", nodeId: rest.slice(0, sep), role: rest.slice(sep + 1) };
    }
  }
  if (key.startsWith("library:")) {
    return { scope: "library", nodeId: "", role: key.slice("library:".length) };
  }
  return { scope: "flow", nodeId: "", role: key.startsWith("flow:") ? key.slice("flow:".length) : key };
}

export function defaultLuaStub(role: string): string {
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

export function listDagScriptTargets(spec: Definition, libraries: LibraryRecord[] = []): DagScriptTarget[] {
  const targets: DagScriptTarget[] = [];

  for (const n of spec.nodes ?? []) {
    const title = n.name ? `${n.name} (${n.id})` : n.id;
    targets.push({
      key: targetKey("node", n.id, "transformer"),
      label: `${title} · Transformer`,
      scope: "node",
      nodeId: n.id,
      role: "transformer",
      scriptKind: "transformer",
      readonly: false,
      code: n.transformer?.script ?? "",
    });
    targets.push({
      key: targetKey("node", n.id, "filter"),
      label: `${title} · Filter`,
      scope: "node",
      nodeId: n.id,
      role: "filter",
      scriptKind: "filter",
      readonly: false,
      code: n.filter?.script ?? "",
    });
    if (n.kind === "output") {
      targets.push({
        key: targetKey("node", n.id, "response_transformer"),
        label: `${title} · Response Transformer`,
        scope: "node",
        nodeId: n.id,
        role: "response_transformer",
        scriptKind: "response_transformer",
        readonly: false,
        code: n.response_transformer?.script ?? "",
      });
    }
    if ((n.type === "script" || n.type === "script-source" || n.type === "script-dest") && (n.kind === "input" || n.kind === "output")) {
      const role = n.kind === "input" ? "source" : "dest";
      const props = (n.properties ?? {}) as Record<string, unknown>;
      targets.push({
        key: targetKey("node", n.id, role),
        label: `${title} · Script ${role === "source" ? "poll(ctx)" : "send(msg, ctx)"}`,
        scope: "node",
        nodeId: n.id,
        role,
        scriptKind: role === "source" ? "script_source" : "script_dest",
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
      readonly: true,
      code: lib.code ?? "",
    });
  }

  return targets;
}

export function applyTargetCodeToDefinition(spec: Definition, targetKeyStr: string, code: string): Definition {
  const { scope, nodeId, role } = parseTargetKey(targetKeyStr);
  if (scope === "library") {
    return spec;
  }
  const trimmed = code.trim();
  const scriptObj = trimmed ? { language: "lua", script: code } : undefined;

  if (scope === "flow") {
    const prevScripts = { ...(spec.scripts ?? {}) };
    if (role === "preprocess" || role === "postprocess" || role === "on_deploy" || role === "on_undeploy") {
      if (scriptObj) {
        prevScripts[role] = scriptObj;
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
      return { ...n, filter: scriptObj };
    }
    if (role === "transformer") {
      return { ...n, transformer: scriptObj };
    }
    if (role === "response_transformer") {
      return { ...n, response_transformer: scriptObj };
    }
    if (role === "source" || role === "dest") {
      const nextProps = { ...(n.properties ?? {}), code };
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
