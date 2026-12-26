// SPDX-License-Identifier: MPL-2.0

export interface BuildSummary {
  name: string;
  outDir: string;
  jsHref: string;
  cssHref: string;
  shellGzipBytes: number;
}

export function buildAll(options?: { outRoot?: string }): Promise<BuildSummary[]>;
