// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, svg, type TemplateResult } from "lit";

const ICON_PATHS = {
  flow: svg`<path d="M4 6h5v4H4zm11 0h5v4h-5zM9 8h6M15 14h5v4h-5zm-6 0v-2h6v2" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  map: svg`<path d="M3 6l6-2 6 2 6-2v14l-6 2-6-2-6 2V6zm6-2v14m6-12v14" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  dashboard: svg`<path d="M4 4h7v7H4zm9 0h7v4h-7zm0 7h7v9h-7zm-9 3h7v6H4z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>`,
  message: svg`<path d="M4 6h16v12H4zM4 7l8 6 8-6" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  audit: svg`<path d="M6 3h9l4 4v14H6V3zm8 1v4h4M9 12h6M9 16h6" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  shield: svg`<path d="M12 3l8 3v6c0 5-3.5 8.5-8 9.8C7.5 20.5 4 17 4 12V6l8-3z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>`,
  library: svg`<path d="M4 5h4v14H4zm6 0h4v14h-4zm6 1l4 13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  connection: svg`<path d="M9 15l6-6m-8 4l-2 2a3 3 0 004 4l2-2m4-12l2-2a3 3 0 014 4l-2 2" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  settings: svg`<path d="M12 8.5a3.5 3.5 0 100 7 3.5 3.5 0 000-7zm0-5v2m0 13v2m8.5-8.5h-2m-13 0h-2m14.1-6.1l-1.4 1.4M7.3 16.7l-1.4 1.4m12.2 0l-1.4-1.4M7.3 7.3L5.9 5.9" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  user: svg`<path d="M12 12a4 4 0 100-8 4 4 0 000 8zm-7 8a7 7 0 0114 0" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  logout: svg`<path d="M14 4h5v16h-5M10 16l4-4-4-4m4 4H4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  key: svg`<path d="M8 15a4 4 0 113.5-2H20v3h-3v2h-3v-3h-2.5A4 4 0 018 15z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  search: svg`<circle cx="11" cy="11" r="6" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M16 16l4 4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  plus: svg`<path d="M12 5v14M5 12h14" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>`,
  trash: svg`<path d="M4 7h16M9 7V4h6v3m-8 0l1 13h8l1-13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  edit: svg`<path d="M4 20h4l11-11-4-4L4 16v4z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>`,
  copy: svg`<rect x="8" y="8" width="11" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M5 15H4V4h11v1" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  download: svg`<path d="M12 4v11m0 0l-4-4m4 4l4-4M5 19h14" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  upload: svg`<path d="M12 15V4m0 0l-4 4m4-4l4 4M5 19h14" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  refresh: svg`<path d="M20 11a8 8 0 10-2.3 5.6M20 4v7h-7" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  play: svg`<polygon points="7,5 19,12 7,19" fill="currentColor"/>`,
  pause: svg`<rect x="6" y="5" width="4" height="14" fill="currentColor"/><rect x="14" y="5" width="4" height="14" fill="currentColor"/>`,
  stop: svg`<rect x="6" y="6" width="12" height="12" fill="currentColor"/>`,
  check: svg`<path d="M5 12l5 5L19 7" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>`,
  x: svg`<path d="M6 6l12 12M18 6L6 18" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/>`,
  warn: svg`<path d="M12 4l9 16H3L12 4zm0 6v4m0 3h.01" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  info: svg`<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M12 11v5m0-8h.01" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>`,
  sun: svg`<circle cx="12" cy="12" r="4" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M12 2v2m0 16v2m10-10h-2M4 12H2m17.1-7.1l-1.4 1.4M6.3 17.7l-1.4 1.4m14.2 0l-1.4-1.4M6.3 6.3L4.9 4.9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  moon: svg`<path d="M20 14.5A8.5 8.5 0 019.5 4a8.5 8.5 0 1010.5 10.5z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>`,
  menu: svg`<path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>`,
  "chevron-down": svg`<path d="M6 9l6 6 6-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>`,
  "chevron-right": svg`<path d="M9 6l6 6-6 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>`,
  lock: svg`<rect x="5" y="11" width="14" height="9" rx="2" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M8 11V7a4 4 0 018 0v4" fill="none" stroke="currentColor" stroke-width="1.7"/>`,
  eye: svg`<path d="M2 12s4-6 10-6 10 6 10 6-4 6-10 6-10-6-10-6z" fill="none" stroke="currentColor" stroke-width="1.7"/><circle cx="12" cy="12" r="2.5" fill="none" stroke="currentColor" stroke-width="1.7"/>`,
  "eye-off": svg`<path d="M3 3l18 18M10.5 6.2A10 10 0 0122 12s-4 6-10 6a10 10 0 01-5.5-1.7M5 8.5C3.2 10.2 2 12 2 12s4 6 10 6" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>`,
  circle: svg`<circle cx="12" cy="12" r="6" fill="none" stroke="currentColor" stroke-width="2"/>`,
  debug: svg`<path d="M8 10h8v4a4 4 0 0 1-8 0v-4zM9.5 10V8.5a2.5 2.5 0 0 1 5 0V10M9 5l1.5 2M15 5l-1.5 2M5 12h3M16 12h3M5.5 8.5L8 10.5M18.5 8.5L16 10.5M5.5 16.5L8 14.5M18.5 16.5L16 14.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`,
  "debug-continue": svg`<rect x="4" y="5" width="2.5" height="14" rx="0.8" fill="currentColor"/><polygon points="9.5,5 20,12 9.5,19" fill="currentColor"/>`,
  "debug-step-over": svg`<path d="M5 13a7 7 0 0 1 13.5-2.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="M15 11h4V7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="18" r="2.2" fill="currentColor"/>`,
  "debug-step-into": svg`<path d="M12 4v10m-4.5-4L12 14.5 16.5 10" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="19" r="2.2" fill="currentColor"/>`,
  "debug-step-out": svg`<path d="M12 14.5V4.5m-4.5 4.5L12 4.5 16.5 9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="19" r="2.2" fill="currentColor"/>`,
  "debug-stop": svg`<rect x="6" y="6" width="12" height="12" rx="1.5" fill="currentColor"/>`,
} as const satisfies Record<string, TemplateResult>;

export type IconName = keyof typeof ICON_PATHS;

export class JcIcon extends LitElement {
  static properties = {
    name: { type: String },
    size: { type: Number },
    label: { type: String },
  };

  declare name: IconName;
  declare size: number;
  declare label: string;

  static styles = css`
    :host {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      vertical-align: middle;
      line-height: 0;
    }
    svg {
      display: block;
    }
  `;

  constructor() {
    super();
    this.name = "info";
    this.size = 16;
    this.label = "";
  }

  render() {
    const content = ICON_PATHS[this.name] ?? ICON_PATHS.info;
    const isDecorative = !this.label;
    return html`<svg
      width=${this.size}
      height=${this.size}
      viewBox="0 0 24 24"
      role=${isDecorative ? "presentation" : "img"}
      aria-hidden=${isDecorative ? "true" : "false"}
      aria-label=${this.label || ""}
    >
      ${content}
    </svg>`;
  }
}

if (!customElements.get("jc-icon")) {
  customElements.define("jc-icon", JcIcon);
}
