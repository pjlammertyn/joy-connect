// SPDX-License-Identifier: MPL-2.0
// Build script for joy-connect-designer and joy-connect-viewer Lit SPAs.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(webRoot, "..");

const SHELL_GZIP_BUDGET_BYTES = 150 * 1024;

function parseArgs(argv) {
  let outRoot = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out-root" && i + 1 < argv.length) {
      outRoot = path.resolve(argv[++i]);
    }
  }
  return { outRoot };
}

function normalizeSlash(p) {
  return p.replace(/\\/g, "/");
}

function checkBundleIsolation(appName, inputs) {
  const forbidden =
    appName === "viewer"
      ? [
          "designer/src/",
          "flow-list-view",
          "flow-editor",
          "script-editor",
          "@codemirror",
          "codemirror",
          "jc-code-editor",
          "cm6-lua-loader",
          "jc-rule-builder",
          "audit-view",
          "jc-security-view",
        ]
      : ["viewer/src/", "viewer-dashboard-view", "viewer-flows-view", "message-browser"];

  for (const rawInput of inputs) {
    const norm = normalizeSlash(rawInput);
    for (const marker of forbidden) {
      if (norm.includes(marker)) {
        throw new Error(
          `Bundle isolation violation in ${appName}: forbidden input ${norm} (matched ${marker})`,
        );
      }
    }
  }
}

function renderIndexHTML({ title, rootTag, jsHref, cssHref }) {
  const cssLine = cssHref
    ? `\n    <link rel="stylesheet" href="${cssHref}" />`
    : "";
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="color-scheme" content="light dark" />
    <title>${title}</title>${cssLine}
  </head>
  <body>
    <${rootTag}></${rootTag}>
    <script type="module" src="${jsHref}"></script>
  </body>
</html>
`;
}

export async function buildAll(options = {}) {
  const { outRoot = "" } = options;
  const targets = [
    {
      name: "designer",
      title: "Joy Connect Designer",
      rootTag: "jc-designer-app",
      entry: path.join(webRoot, "designer", "src", "main.ts"),
      outDir: outRoot
        ? path.join(outRoot, "designer")
        : path.join(repoRoot, "cmd", "joy-connect-designer", "dist"),
    },
    {
      name: "viewer",
      title: "Joy Connect Viewer",
      rootTag: "jc-viewer-app",
      entry: path.join(webRoot, "viewer", "src", "main.ts"),
      outDir: outRoot
        ? path.join(outRoot, "viewer")
        : path.join(repoRoot, "cmd", "joy-connect-viewer", "dist"),
    },
  ];

  const summaries = [];
  for (const app of targets) {
    fs.rmSync(app.outDir, { recursive: true, force: true });
    fs.mkdirSync(app.outDir, { recursive: true });

    const res = await esbuild.build({
      absWorkingDir: webRoot,
      entryPoints: [path.relative(webRoot, app.entry)],
      outdir: app.outDir,
      outbase: path.dirname(app.entry),
      bundle: true,
      format: "esm",
      splitting: true,
      minify: true,
      sourcemap: false,
      metafile: true,
      target: ["es2022"],
      entryNames: "assets/[name]-[hash]",
      chunkNames: "assets/chunk-[hash]",
      assetNames: "assets/[name]-[hash]",
      logLevel: "silent",
    });

    if (res.errors.length > 0) {
      throw new Error(`esbuild errors in ${app.name}: ${JSON.stringify(res.errors)}`);
    }

    const inputs = Object.keys(res.metafile.inputs);
    checkBundleIsolation(app.name, inputs);

    let entryRelJS = "";
    let entryRelCSS = "";
    for (const [outFile, meta] of Object.entries(res.metafile.outputs)) {
      if (meta.entryPoint && normalizeSlash(meta.entryPoint).endsWith("/main.ts")) {
        const absOut = path.resolve(webRoot, outFile);
        entryRelJS = "/" + normalizeSlash(path.relative(app.outDir, absOut));
        if (meta.cssBundle) {
          const absCSS = path.resolve(webRoot, meta.cssBundle);
          entryRelCSS = "/" + normalizeSlash(path.relative(app.outDir, absCSS));
        }
      }
    }
    if (!entryRelJS) {
      throw new Error(`Could not locate main.ts entry output for ${app.name}`);
    }

    const jsGzipBytes = zlib.gzipSync(
      fs.readFileSync(path.join(app.outDir, entryRelJS.slice(1))),
    ).length;
    const cssGzipBytes = entryRelCSS
      ? zlib.gzipSync(fs.readFileSync(path.join(app.outDir, entryRelCSS.slice(1)))).length
      : 0;
    const totalShellGzip = jsGzipBytes + cssGzipBytes;
    if (totalShellGzip > SHELL_GZIP_BUDGET_BYTES) {
      throw new Error(
        `Shell gzip budget exceeded for ${app.name}: ${totalShellGzip} B > ${SHELL_GZIP_BUDGET_BYTES} B`,
      );
    }

    const html = renderIndexHTML({
      title: app.title,
      rootTag: app.rootTag,
      jsHref: entryRelJS,
      cssHref: entryRelCSS,
    });
    fs.writeFileSync(path.join(app.outDir, "index.html"), html, "utf8");

    summaries.push({
      name: app.name,
      outDir: app.outDir,
      jsHref: entryRelJS,
      cssHref: entryRelCSS,
      shellGzipBytes: totalShellGzip,
    });
  }
  return summaries;
}

const isDirect =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  const { outRoot } = parseArgs(process.argv.slice(2));
  const results = await buildAll({ outRoot });
  for (const r of results) {
    const kib = (r.shellGzipBytes / 1024).toFixed(1);
    console.log(
      `built ${r.name}: ${r.jsHref}${r.cssHref ? ` + ${r.cssHref}` : ""} (${kib} KiB gzip / 150.0 KiB G0 max)`,
    );
  }
}
