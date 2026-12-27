// SPDX-License-Identifier: MPL-2.0
// G3 Workspace Map canvas component shared by Designer (editable) and Viewer (strictly read-only).

import { LitElement, css, html, svg } from "lit";
import type { Flow } from "../api/generated.js";
import type { NodePosition } from "../flows/canvas-layout.js";
import { computeEdgePath, exportFlowSvg, layoutLayered } from "../flows/jc-flow-core.js";
import "./jc-flow-minimap.js";

export interface CrossFlowLink {
  id: string;
  from: string;
  to: string;
  writerNodeId: string;
  label: string;
}

export interface ExternalSystemNode {
  id: string;
  label: string;
  flowId: string;
  direction: "inbound" | "outbound";
}

export function extractCrossFlowLinks(flows: Flow[]): CrossFlowLink[] {
  const links: CrossFlowLink[] = [];
  for (const f of flows) {
    for (const n of f.spec?.nodes ?? []) {
      if (n.kind === "output" && (n.type === "flow-writer" || n.type === "flow")) {
        const props = (n.properties ?? {}) as Record<string, unknown>;
        const target = typeof props.target_flow_id === "string" ? props.target_flow_id : "";
        if (target) {
          links.push({
            id: `${f.id}:${n.id}`,
            from: f.id,
            to: target,
            writerNodeId: n.id,
            label: n.name || n.id,
          });
        }
      }
    }
  }
  return links;
}

export function extractExternalSystems(flows: Flow[]): ExternalSystemNode[] {
  const out: ExternalSystemNode[] = [];
  for (const f of flows) {
    for (const n of f.spec?.nodes ?? []) {
      const props = (n.properties ?? {}) as Record<string, unknown>;
      const endpoint =
        (typeof props.base_url === "string" && props.base_url) ||
        (typeof props.url === "string" && props.url) ||
        (typeof props.host === "string" && props.host ? `${props.host}:${props.port ?? ""}` : "") ||
        (typeof props.addr === "string" && props.addr) ||
        "";
      if (!endpoint) continue;
      const sanitized = endpoint.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi, "$1***@");
      out.push({
        id: `sys:${f.id}:${n.id}`,
        label: sanitized.slice(0, 26),
        flowId: f.id,
        direction: n.kind === "input" ? "inbound" : "outbound",
      });
    }
  }
  return out;
}

export class JcWorkspaceCanvas extends LitElement {
  static properties = {
    flows: { attribute: false },
    positions: { attribute: false },
    readonly: { type: Boolean },
    showSystems: { type: Boolean, state: true },
    viewMode: { type: String, state: true }, // canvas | table
    selectedFlowId: { type: String, state: true },
    connectFromFlow: { type: String, state: true },
  };

  declare flows: Flow[];
  declare positions: Record<string, NodePosition>;
  declare readonly: boolean;
  declare showSystems: boolean;
  declare viewMode: "canvas" | "table";
  declare selectedFlowId: string;
  declare connectFromFlow: string;

  static styles = css`
    :host { display: grid; gap: 10px; }
    .bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
    .grp { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
    .map-wrap {
      overflow: auto;
      min-block-size: 380px;
      max-block-size: 600px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      background-image: radial-gradient(var(--jc-border) 1px, transparent 1px);
      background-size: 20px 20px;
    }
    svg.ws-svg { display: block; user-select: none; }
    rect.flow-card {
      rx: 8;
      ry: 8;
      fill: var(--jc-surface);
      stroke: var(--jc-border);
      stroke-width: 1.5;
    }
    g.flow-node { cursor: pointer; }
    g.flow-node.selected rect.flow-card { stroke: var(--jc-accent, #2563eb); stroke-width: 2.5; }
    g.flow-node.connect-src rect.flow-card { stroke: var(--jc-ok, #16a34a); stroke-dasharray: 5 3; stroke-width: 2.5; }
    rect.sys-card {
      rx: 6;
      ry: 6;
      fill: var(--jc-surface-2);
      stroke: var(--jc-text-muted, #64748b);
      stroke-dasharray: 4 3;
    }
    path.link-edge { fill: none; stroke: var(--jc-accent, #2563eb); stroke-width: 2.2; cursor: pointer; }
    path.sys-edge { fill: none; stroke: var(--jc-text-muted, #64748b); stroke-width: 1.4; stroke-dasharray: 4 4; }
    text.title { fill: var(--jc-text, #0f172a); font-size: 13px; font-weight: 600; font-family: var(--jc-font-sans, system-ui); }
    text.sub { fill: var(--jc-text-muted, #64748b); font-size: 11px; font-family: var(--jc-font-mono, monospace); }
    .hint { font-size: var(--jc-text-xs, 12px); color: var(--jc-text-muted); }
  `;

  constructor() {
    super();
    this.flows = [];
    this.positions = {};
    this.readonly = false;
    this.showSystems = false;
    this.viewMode = "canvas";
    this.selectedFlowId = "";
    this.connectFromFlow = "";
  }

  private computePositions(): Record<string, NodePosition> {
    const links = extractCrossFlowLinks(this.flows);
    const auto = layoutLayered(
      this.flows.map((f) => ({ id: f.id, width: 220, height: 80 })),
      links.map((l) => ({ from: l.from, to: l.to })),
      { direction: "LR", nodeWidth: 220, nodeHeight: 80, rankGap: 96, nodeGap: 48 },
    );
    return { ...auto, ...(this.positions ?? {}) };
  }

  private onFlowClick(fl: Flow) {
    if (!this.readonly && this.connectFromFlow) {
      if (this.connectFromFlow !== fl.id) {
        this.dispatchEvent(
          new CustomEvent("jc-workspace-link-create", {
            detail: { from: this.connectFromFlow, to: fl.id },
            bubbles: true,
            composed: true,
          }),
        );
      }
      this.connectFromFlow = "";
      return;
    }
    this.selectedFlowId = fl.id;
    this.dispatchEvent(
      new CustomEvent("jc-workspace-flow-select", {
        detail: { flowId: fl.id },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onFlowDblClick(fl: Flow) {
    this.dispatchEvent(
      new CustomEvent("jc-workspace-flow-open", {
        detail: { flowId: fl.id },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private exportSvg() {
    const pos = this.computePositions();
    const links = extractCrossFlowLinks(this.flows);
    const svgText = exportFlowSvg(
      "Joy Connect Workspace Map",
      this.flows.map((f) => ({
        id: f.id,
        label: f.name,
        sublabel: `${(f.spec?.nodes ?? []).length} nodes · rev ${f.revision}`,
        kind: "internal",
        x: pos[f.id]?.x ?? 40,
        y: pos[f.id]?.y ?? 40,
        width: 220,
        height: 80,
      })),
      links.map((l) => ({ from: l.from, to: l.to, label: l.label })),
    );
    this.dispatchEvent(new CustomEvent("jc-export-svg", { detail: { svg: svgText }, bubbles: true, composed: true }));
  }

  render() {
    const links = extractCrossFlowLinks(this.flows);
    const systems = this.showSystems ? extractExternalSystems(this.flows) : [];
    const pos = this.computePositions();

    let maxX = 680;
    let maxY = 380;
    for (const f of this.flows) {
      const p = pos[f.id] ?? { x: 40, y: 40 };
      maxX = Math.max(maxX, p.x + 260);
      maxY = Math.max(maxY, p.y + 140);
    }
    if (systems.length > 0) {
      maxX += 260;
    }

    return html`
      <div class="bar">
        <div class="grp">
          <jc-button size="sm" variant=${this.viewMode === "canvas" ? "primary" : "ghost"} @click=${() => (this.viewMode = "canvas")}>
            Canvas
          </jc-button>
          <jc-button size="sm" variant=${this.viewMode === "table" ? "primary" : "ghost"} @click=${() => (this.viewMode = "table")}>
            Outline Table
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${() => (this.showSystems = !this.showSystems)}>
            ${this.showSystems ? "Hide External Systems" : "External Systems"}
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${this.exportSvg}>Export SVG</jc-button>
          ${!this.readonly
            ? html`
                <jc-button
                  size="sm"
                  variant=${this.connectFromFlow ? "primary" : "secondary"}
                  ?disabled=${!this.selectedFlowId}
                  @click=${() => (this.connectFromFlow = this.connectFromFlow ? "" : this.selectedFlowId)}
                >
                  ${this.connectFromFlow ? "Click target Flow..." : "Link Selected Flow →"}
                </jc-button>
              `
            : html`<span class="hint">Read-only Workspace Map</span>`}
        </div>
        <span class="hint">${this.flows.length} flows · ${links.length} cross-flow links</span>
      </div>

      ${this.viewMode === "table"
        ? html`
            <jc-table
              caption="Workspace Flows & Cross-Flow Links"
              .columns=${[
                { key: "name", header: "Flow" },
                { key: "group", header: "Group" },
                { key: "nodes", header: "Nodes" },
                { key: "linksOut", header: "Sends To" },
              ]}
              .rows=${this.flows.map((f) => ({
                id: f.id,
                name: f.name,
                group: f.group || "-",
                nodes: (f.spec?.nodes ?? []).length,
                linksOut: links.filter((l) => l.from === f.id).map((l) => l.to).join(", ") || "-",
              }))}
              @jc-row-activate=${(e: CustomEvent<{ row: { id: string } }>) => {
                const fl = this.flows.find((x) => x.id === e.detail.row.id);
                if (fl) this.onFlowDblClick(fl);
              }}
            ></jc-table>
          `
        : html`
            <div class="map-wrap" role="application" aria-roledescription="workspace map" aria-label="Cross-Flow Workspace Canvas">
              <svg class="ws-svg" width=${maxX} height=${maxY} viewBox=${`0 0 ${maxX} ${maxY}`}>
                <defs>
                  <marker id="ws-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"></path>
                  </marker>
                </defs>

                ${links.map((l) => {
                  const a = pos[l.from];
                  const b = pos[l.to];
                  if (!a || !b) return svg``;
                  const d = computeEdgePath("bezier", { x: a.x + 220, y: a.y + 40 }, { x: b.x, y: b.y + 40 });
                  return svg`
                    <path
                      class="link-edge"
                      d=${d}
                      marker-end="url(#ws-arrow)"
                      @click=${() => {
                        if (!this.readonly) {
                          this.dispatchEvent(
                            new CustomEvent("jc-workspace-link-delete", {
                              detail: { link: l },
                              bubbles: true,
                              composed: true,
                            }),
                          );
                        }
                      }}
                    >
                      <title>${l.from} → ${l.to} (${l.label})</title>
                    </path>
                  `;
                })}

                ${this.flows.map((f) => {
                  const p = pos[f.id] ?? { x: 40, y: 40 };
                  const cls = [
                    "flow-node",
                    this.selectedFlowId === f.id ? "selected" : "",
                    this.connectFromFlow === f.id ? "connect-src" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  const inCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "input").length;
                  const intCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "internal").length;
                  const outCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "output").length;
                  return svg`
                    <g
                      class=${cls}
                      transform=${`translate(${p.x}, ${p.y})`}
                      @click=${() => this.onFlowClick(f)}
                      @dblclick=${() => this.onFlowDblClick(f)}
                    >
                      <rect class="flow-card" x="0" y="0" width="220" height="80"></rect>
                      <text class="title" x="14" y="28">${f.name.slice(0, 24)}</text>
                      <text class="sub" x="14" y="48">${inCnt}in · ${intCnt}int · ${outCnt}out · rev ${f.revision}</text>
                      <text class="sub" x="14" y="66">${f.enabled ? "● ENABLED" : "○ DISABLED"}${f.group ? ` · ${f.group}` : ""}</text>
                    </g>
                  `;
                })}

                ${systems.map((sys, idx) => {
                  const fp = pos[sys.flowId] ?? { x: 40, y: 40 };
                  const sx = maxX - 230;
                  const sy = 40 + idx * 68;
                  const d = computeEdgePath("straight", { x: fp.x + 220, y: fp.y + 40 }, { x: sx, y: sy + 24 });
                  return svg`
                    <path class="sys-edge" d=${d}></path>
                    <g transform=${`translate(${sx}, ${sy})`}>
                      <rect class="sys-card" x="0" y="0" width="200" height="48"></rect>
                      <text class="sub" x="10" y="20">EXTERNAL (${sys.direction})</text>
                      <text class="sub" x="10" y="38">${sys.label}</text>
                    </g>
                  `;
                })}
              </svg>
            </div>
          `}
    `;
  }
}

if (!customElements.get("jc-workspace-canvas")) {
  customElements.define("jc-workspace-canvas", JcWorkspaceCanvas);
}
