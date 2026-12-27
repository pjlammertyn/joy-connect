// SPDX-License-Identifier: MPL-2.0
// Development server using esbuild context + HTTP proxy to joy-connect-engine.

import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

const appArg = process.argv.find((a) => a.startsWith("--app="));
const app = appArg ? appArg.split("=")[1] : "designer";
if (app !== "designer" && app !== "viewer") {
  console.error("usage: node scripts/dev.mjs --app=designer|viewer");
  process.exit(2);
}

const port = Number(process.env.PORT || (app === "designer" ? 5173 : 5174));
const upstream = new URL(process.env.JOY_CONNECT_ENGINE_URL || "http://127.0.0.1:8443");
const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), `jc-dev-${app}-`));

const ctx = await esbuild.context({
  absWorkingDir: webRoot,
  entryPoints: [`${app}/src/main.ts`],
  outdir: tmpOut,
  bundle: true,
  format: "esm",
  splitting: true,
  sourcemap: true,
  entryNames: "assets/[name]",
  chunkNames: "assets/[name]-[hash]",
  target: ["es2022"],
});
await ctx.watch();

const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);

const server = http.createServer((req, res) => {
  const host = (req.headers.host || "").toLowerCase();
  if (!allowedHosts.has(host)) {
    res.writeHead(403, { "Content-Type": "text/plain" }).end("forbidden host");
    return;
  }
  const urlPath = (req.url || "/").split("?")[0];
  if (
    urlPath.startsWith("/api/") ||
    urlPath === "/openapi.json" ||
    urlPath === "/metrics"
  ) {
    const proxyReq = http.request(
      {
        hostname: upstream.hostname,
        port: upstream.port,
        path: req.url,
        method: req.method,
        headers: req.headers,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      },
    );
    proxyReq.on("error", (err) => {
      res.writeHead(502, { "Content-Type": "text/plain" });
      res.end(`upstream error: ${err.message}`);
    });
    req.pipe(proxyReq);
    return;
  }

  if (urlPath.startsWith("/assets/")) {
    let decoded;
    try {
      decoded = decodeURIComponent(urlPath);
    } catch {
      res.writeHead(400).end("bad request");
      return;
    }
    const assetPath = path.resolve(tmpOut, `.${decoded}`);
    if (!assetPath.startsWith(tmpOut + path.sep)) {
      res.writeHead(403).end("forbidden");
      return;
    }
    if (fs.existsSync(assetPath) && fs.statSync(assetPath).isFile()) {
      const ct = assetPath.endsWith(".css")
        ? "text/css; charset=utf-8"
        : "application/javascript; charset=utf-8";
      res.writeHead(200, { "Content-Type": ct, "Cache-Control": "no-store" });
      fs.createReadStream(assetPath).pipe(res);
      return;
    }
    res.writeHead(404).end("not found");
    return;
  }

  const rootTag = app === "designer" ? "jc-designer-app" : "jc-viewer-app";
  const cssExists = fs.existsSync(path.join(tmpOut, "assets", "main.css"));
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="color-scheme" content="light dark" />
    <title>Joy Connect ${app === "designer" ? "Designer" : "Viewer"} (dev)</title>
    ${cssExists ? '<link rel="stylesheet" href="/assets/main.css" />' : ""}
  </head>
  <body>
    <${rootTag}></${rootTag}>
    <script type="module" src="/assets/main.js"></script>
  </body>
</html>
`);
});

server.listen(port, "127.0.0.1", () => {
  console.log(`dev ${app} server listening on http://127.0.0.1:${port} -> ${upstream.origin}`);
});
