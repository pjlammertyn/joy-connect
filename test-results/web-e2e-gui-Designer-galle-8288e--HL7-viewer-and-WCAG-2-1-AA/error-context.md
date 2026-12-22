# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: web\e2e\gui.spec.ts >> Designer gallery, CodeMirror 6 Lua editor, breakpoint gutter, rule builder, HL7 viewer, and WCAG 2.1 AA
- Location: web\e2e\gui.spec.ts:350:1

# Error details

```
Error: page.goto: net::ERR_NETWORK_ACCESS_DENIED at http://127.0.0.1:16004/dev/gallery
Call log:
  - navigating to "http://127.0.0.1:16004/dev/gallery", waiting until "networkidle"

```

# Test source

```ts
  255 |           ],
  256 |         });
  257 |       }
  258 |       if (pathname === "/api/v1/flows/fl-1/messages/1/related") {
  259 |         return json(200, {
  260 |           correlation_id: "corr-adt-1",
  261 |           items: [
  262 |             {
  263 |               flow_id: "fl-2",
  264 |               flow_name: "EMR Outbound",
  265 |               message_id: 9,
  266 |               correlation_id: "corr-adt-1",
  267 |               status: "SENT",
  268 |               received_at_ns: 1797150001000000000,
  269 |             },
  270 |           ],
  271 |         });
  272 |       }
  273 |       if (pathname === "/api/v1/storage/files") {
  274 |         return json(200, { items: [] });
  275 |       }
  276 |       if (pathname === "/api/v1/alerts/rules" || pathname === "/api/v1/alerts/events") {
  277 |         return json(200, { items: [] });
  278 |       }
  279 |       if (pathname === "/api/v1/client-errors") {
  280 |         return json(204, {});
  281 |       }
  282 |       return json(200, { items: [] });
  283 |     }
  284 | 
  285 |     // Static assets + SPA fallback
  286 |     const safeRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, "").replace(/^[/\\]+/, "");
  287 |     let candidate = path.join(distDir, safeRel || "index.html");
  288 |     if (!fs.existsSync(candidate) || fs.statSync(candidate).isDirectory()) {
  289 |       candidate = path.join(distDir, "index.html");
  290 |     }
  291 |     const bytes = fs.readFileSync(candidate);
  292 |     res.writeHead(200, { "Content-Type": mimeTypeFor(candidate) });
  293 |     res.end(bytes);
  294 |   });
  295 | 
  296 |   await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  297 |   const addr = server.address();
  298 |   if (!addr || typeof addr === "string") {
  299 |     throw new Error("Expected ephemeral TCP port");
  300 |   }
  301 | 
  302 |   return {
  303 |     baseUrl: `http://127.0.0.1:${addr.port}`,
  304 |     async close() {
  305 |       for (const client of sseClients) {
  306 |         client.end();
  307 |       }
  308 |       sseClients.clear();
  309 |       await new Promise<void>((resolve) => server.close(() => resolve()));
  310 |     },
  311 |   };
  312 | }
  313 | 
  314 | function attachErrorTracker(page: Page): () => void {
  315 |   const errors: string[] = [];
  316 |   page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  317 |   page.on("console", (msg) => {
  318 |     if (msg.type() === "error") {
  319 |       errors.push(`console.error: ${msg.text()}`);
  320 |     }
  321 |   });
  322 |   return () => {
  323 |     expect(errors, `Unexpected browser errors:\n${errors.join("\n")}`).toEqual([]);
  324 |   };
  325 | }
  326 | 
  327 | async function assertWcagAA(page: Page, contextLabel: string): Promise<void> {
  328 |   const results = await new AxeBuilder({ page })
  329 |     .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
  330 |     .analyze();
  331 |   const severe = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  332 |   expect(
  333 |     severe,
  334 |     `Axe WCAG 2.1 AA serious/critical violations on ${contextLabel}:\n${JSON.stringify(severe, null, 2)}`,
  335 |   ).toEqual([]);
  336 | }
  337 | 
  338 | let designerServer: FixtureServer;
  339 | let viewerServer: FixtureServer;
  340 | 
  341 | test.beforeAll(async () => {
  342 |   designerServer = await startFixtureServer(DESIGNER_DIST);
  343 |   viewerServer = await startFixtureServer(VIEWER_DIST);
  344 | });
  345 | 
  346 | test.afterAll(async () => {
  347 |   await Promise.all([designerServer?.close(), viewerServer?.close()]);
  348 | });
  349 | 
  350 | test("Designer gallery, CodeMirror 6 Lua editor, breakpoint gutter, rule builder, HL7 viewer, and WCAG 2.1 AA", async ({
  351 |   page,
  352 | }) => {
  353 |   const assertNoErrors = attachErrorTracker(page);
  354 | 
> 355 |   await page.goto(`${designerServer.baseUrl}/dev/gallery`, { waitUntil: "networkidle" });
      |              ^ Error: page.goto: net::ERR_NETWORK_ACCESS_DENIED at http://127.0.0.1:16004/dev/gallery
  356 |   await expect(page.locator("jc-hl7-viewer")).toBeVisible();
  357 |   await expect(page.locator("jc-hl7-viewer").getByText("MSH")).toBeVisible();
  358 |   await assertWcagAA(page, "designer /dev/gallery");
  359 | 
  360 |   await page.goto(`${designerServer.baseUrl}/flows/fl-1`, { waitUntil: "networkidle" });
  361 |   await expect(page.locator("h1")).toContainText("ADT Admission Intake");
  362 | 
  363 |   await page.getByRole("button", { name: /Scripts & Test/i }).first().click();
  364 | 
  365 |   const cmEditor = page.locator("jc-code-editor .cm-editor");
  366 |   await expect(cmEditor).toBeVisible();
  367 | 
  368 |   // Toggle a breakpoint on line 1 in CodeMirror breakpoint gutter
  369 |   const firstGutterCell = page.locator("jc-code-editor .cm-breakpoint-gutter .cm-gutterElement").nth(1);
  370 |   await firstGutterCell.click();
  371 |   await expect(page.locator("jc-code-editor .bp-summary")).toContainText("Breakpoints: 1");
  372 | 
  373 |   // Switch to Rule Builder and convert rules to Lua
  374 |   await page.getByRole("button", { name: "Rule Builder" }).click();
  375 |   await expect(page.locator("jc-rule-builder")).toBeVisible();
  376 |   await page.getByRole("button", { name: "Convert to Script" }).click();
  377 |   await expect(cmEditor).toContainText("function transform(msg, ctx)");
  378 | 
  379 |   // Expand HL7 Visual Tree and click a path to insert msg:get(...)
  380 |   const hl7Viewer = page.locator("jc-hl7-viewer");
  381 |   await expect(hl7Viewer).toBeVisible();
  382 |   await hl7Viewer.getByRole("button", { name: "Expand All" }).click();
  383 |   await hl7Viewer.getByRole("button", { name: "PID.5" }).click();
  384 |   await expect(cmEditor).toContainText('msg:get("PID.5")');
  385 | 
  386 |   await assertWcagAA(page, "designer /flows/fl-1 Scripts tab");
  387 | 
  388 |   // Keyboard Command Palette shortcut
  389 |   await page.keyboard.press("Control+k");
  390 |   await expect(page.getByRole("dialog")).toBeVisible();
  391 |   await page.keyboard.press("Escape");
  392 | 
  393 |   assertNoErrors();
  394 | });
  395 | 
  396 | test("Viewer dashboard, read-only topology, workspaces, message HL7 viewer, Cross-Flow Trace, and WCAG 2.1 AA", async ({
  397 |   page,
  398 | }) => {
  399 |   const assertNoErrors = attachErrorTracker(page);
  400 | 
  401 |   await page.goto(`${viewerServer.baseUrl}/`, { waitUntil: "networkidle" });
  402 |   await assertWcagAA(page, "viewer /");
  403 | 
  404 |   await page.goto(`${viewerServer.baseUrl}/flows/fl-1`, { waitUntil: "networkidle" });
  405 |   await expect(page.locator("jc-flow-canvas")).toBeVisible();
  406 |   await assertWcagAA(page, "viewer /flows/fl-1");
  407 | 
  408 |   await page.goto(`${viewerServer.baseUrl}/workspaces`, { waitUntil: "networkidle" });
  409 |   await expect(page.getByText("Admissions Overview")).toBeVisible();
  410 |   await assertWcagAA(page, "viewer /workspaces");
  411 | 
  412 |   await page.goto(`${viewerServer.baseUrl}/operations`, { waitUntil: "networkidle" });
  413 |   await assertWcagAA(page, "viewer /operations");
  414 | 
  415 |   await page.goto(`${viewerServer.baseUrl}/messages`, { waitUntil: "networkidle" });
  416 |   await expect(page.getByRole("button", { name: /#1/i }).first()).toBeVisible();
  417 |   await page.getByRole("button", { name: /#1/i }).first().click();
  418 | 
  419 |   await expect(page.getByRole("heading", { name: /Cross-Flow Trace/i })).toBeVisible();
  420 |   await expect(page.getByText("EMR Outbound")).toBeVisible();
  421 | 
  422 |   await page.getByRole("button", { name: /Load Payload Content/i }).click();
  423 |   await expect(page.locator("jc-hl7-viewer")).toBeVisible();
  424 |   await expect(page.locator("jc-hl7-viewer").getByText("Patient Name")).toBeVisible();
  425 |   await assertWcagAA(page, "viewer /messages detail");
  426 | 
  427 |   assertNoErrors();
  428 | });
  429 | 
```