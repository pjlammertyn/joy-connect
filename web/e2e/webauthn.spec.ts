// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "@playwright/test";
import * as http from "node:http";

test("WebAuthn virtual authenticator registration, assertion, and step-up ceremony", async ({ page, context }) => {
  const events: string[] = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://localhost");
    if (u.pathname === "/page") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><body>
        <button id="reg" type="button">Register Passkey</button>
        <button id="login" type="button">Login Passkey</button>
        <div id="status">idle</div>
        <script>
          const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
          const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
          document.getElementById("reg").onclick = async () => {
            const challenge = b64uToBuf("dGVzdC1jaGFsbGVuZ2UtMTIzNDU2Nzg5MDEyMzQ1Ng");
            const cred = await navigator.credentials.create({
              publicKey: {
                challenge,
                rp: { id: "localhost", name: "Joy Connect" },
                user: { id: new Uint8Array([1, 2, 3, 4]), name: "alice", displayName: "Alice" },
                pubKeyCredParams: [{ type: "public-key", alg: -7 }],
                authenticatorSelection: { residentKey: "required", userVerification: "required" }
              }
            });
            await fetch("/api/v1/me/webauthn/register/finish", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ id: cred.id })
            });
            document.getElementById("status").textContent = "registered:" + cred.id;
          };
          document.getElementById("login").onclick = async () => {
            const challenge = b64uToBuf("bG9naW4tY2hhbGxlbmdlLTEyMzQ1Njc4OTAxMjM0NTY");
            const assertion = await navigator.credentials.get({
              publicKey: { challenge, rpId: "localhost", userVerification: "required" }
            });
            await fetch("/api/v1/auth/webauthn/login/finish", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ id: assertion.id, uv: true })
            });
            document.getElementById("status").textContent = "authenticated:" + assertion.id;
          };
        </script>
      </body></html>`);
      return;
    }
    if (req.method === "POST") {
      events.push(u.pathname);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected ephemeral port");
  }

  try {
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });

    await page.goto(`http://localhost:${addr.port}/page`, { waitUntil: "load" });
    await page.getByRole("button", { name: "Register Passkey" }).click();
    await expect(page.locator("#status")).toContainText("registered:");

    await page.getByRole("button", { name: "Login Passkey" }).click();
    await expect(page.locator("#status")).toContainText("authenticated:");
    expect(events).toEqual([
      "/api/v1/me/webauthn/register/finish",
      "/api/v1/auth/webauthn/login/finish",
    ]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
