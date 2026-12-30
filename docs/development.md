<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect Development Guide

This guide covers local environment setup, Go and Lit frontend workflows, build tags, testing and CI quality gates, VS Code debugging, Windows/Linux platform notes, and cutting release tags.

---

## 1. Prerequisites

| Tool | Required Version | Notes |
| --- | --- | --- |
| **Go** | `1.26+` | All binaries build with `CGO_ENABLED=0` (pure Go, static linking). |
| **Node.js & npm** | `Node 22+` | Required for `web/` (Lit 3, TypeScript, esbuild, unit & E2E tests). |
| **Git** | Any recent | Used by `Makefile` commit stamping (`git rev-parse --short HEAD`). |
| **Varlock (`varlock`)** *(optional)* | Latest | Schema-driven `.env` & secret resolver used by `.vscode/launch.json` (`varlock.dev`). |
| **fnox (`fnox`) + `age`** *(optional)* | Latest | Alternative secret manager (`fnox.toml`) supporting `age` ciphertext encryption, KMS, and vaults (`fnox.jdx.dev`). |
| **Delve (`dlv`)** *(optional)* | Latest | Required for VS Code Go debugging (`go install github.com/go-delve/delve/cmd/dlv@latest`). |
| **staticcheck** *(optional)* | `2025.1.1` | CI lint gate (`go install honnef.co/go/tools/cmd/staticcheck@2025.1.1`). |
| **govulncheck** *(optional)* | `v1.1.4` | Vulnerability scanner (`go install golang.org/x/vuln/cmd/govulncheck@v1.1.4`). |
| **Podman or Docker Compose** *(optional)* | — | Needed only for `deploy/interop/compose.yml` real-service interop tests. |
| **Playwright Chromium** *(optional)* | — | Needed only for browser E2E tests (`npx --prefix web playwright install chromium`). |

---

## 2. Build Variants & Tags

Joy Connect compiles as a static `CGO_ENABLED=0` binary across all targets:

| Build Mode / Tag | What It Includes / Excludes | Example Command |
| --- | --- | --- |
| **Default** | Full engine: SQLite, PostgreSQL/MySQL/MSSQL drivers, Lua + JavaScript (`goja`), WASI guests | `CGO_ENABLED=0 go build -mod=readonly -trimpath ./cmd/joy-connect-engine` |
| **`-tags slim`** | SQLite-only `joy-connect-engine-slim`; omits external SQL drivers and JS engine | `CGO_ENABLED=0 go build -mod=readonly -tags slim -trimpath ./cmd/joy-connect-engine` |
| **`-tags "slim db_postgres ..."`** | Opt-in individual features on top of `slim`: `db_postgres`, `db_mysql`, `db_mssql`, `js` | `CGO_ENABLED=0 go build -mod=readonly -tags "slim db_postgres" ./cmd/joy-connect-engine` |
| **`-tags interop`** | Enables container & loopback interoperability tests under `test/interop/` | `CGO_ENABLED=0 go test -mod=readonly -tags interop -v ./test/interop` |
| **`GOOS=wasip1 GOARCH=wasm`** | Rebuilds embedded WASI Lua/JS sandbox guests (`guest.wasm`, `guest_js.wasm`) | `make build-wasm-guests` (or `build-wasm-guest` / `build-wasm-guest-js`) |

> **Important (`//go:embed all:dist`)**: `cmd/joy-connect-designer` and `cmd/joy-connect-viewer` embed compiled SPA assets from `cmd/joy-connect-designer/dist/` and `cmd/joy-connect-viewer/dist/`. Always run `npm --prefix web run build` before compiling or launching those two binaries.
>
> **Important (`//go:embed *.wasm`)**: `internal/script/wasmguest/guest.wasm` and `internal/script/wasmguestjs/guest_js.wasm` are gitignored build artifacts generated with pure Go (`make build-wasm-guests`). `make vet`, `make test`, `make build`, `Containerfile`, and CI run this automatically; on a fresh clone, run `make build-wasm-guests` once before invoking bare `go build` or `go test`.

---

## 3. Environment & Secrets Management (Varlock or fnox)

Joy Connect supports two optional secret-management workflows so you never commit plaintext credentials to git or leave unencrypted keys on disk:

- **Varlock** ([`.env.schema`](../.env.schema) + `.env.local`): schema-driven `@env-spec` types with hardware-backed local encryption or secret-manager plugins.
- **fnox** ([`fnox.toml`](../fnox.toml) + `fnox.local.toml`): single-binary secret manager with `age` public-key ciphertext encryption, KMS, or vault providers.

### Installing the Varlock CLI

**Via Node.js package manager (requires Node.js 22+):**

```sh
npm install -g varlock
# or with pnpm:
pnpm add -g varlock
```

**Or as a standalone binary (Homebrew / cURL):**

```sh
brew install dmno-dev/tap/varlock
# or on Linux / macOS:
curl -sSfL https://varlock.dev/install.sh | sh -s
```

In VS Code, install the recommended `@env-spec` extension (`varlock.env-spec-language` from [`.vscode/extensions.json`](../.vscode/extensions.json)) for decorator syntax highlighting, type validation, and autocomplete inside `.env.schema`.

### File Layout & Git Tracking

| File | Tracked in Git? | Purpose |
| --- | --- | --- |
| [`.env.schema`](../.env.schema) | Yes | Committed `@env-spec` schema defining Go runtime flags, `JOY_CONNECT*_CONFIG` paths (`./configs/*.dev.toml`), `JOY_CONNECT_ENGINE_URL`, and `@sensitive @required` secret declarations (safe for teams and AI tools). |
| `.env.local` | No (`.gitignore`) | Developer-local overrides and encrypted secrets (`varlock("local:...")`) or vault plugin references. |
| `.env` | No (`.gitignore`) | Ephemeral resolved dotenv file generated by the `varlock: resolve .env` VS Code task (`0600` on Unix / restricted NTFS ACL on Windows, UTF-8 without BOM) for `.vscode/launch.json` `"envFile"`. |

> **Single source of truth:** All service settings (ports, SQLite/audit paths, loopback plaintext mode, log level/format, sandbox) live in gitignored `configs/*.dev.toml`—copy from `configs/*.example.toml` on a fresh clone. `.env.schema`, `fnox.toml`, and `.env` only hold Go runtime flags, `JOY_CONNECT*_CONFIG` file pointers, `JOY_CONNECT_ENGINE_URL` (for `web/scripts/dev.mjs`), and secrets (`JOY_CONNECT_DEV_MASTER_KEY`), so edits to `configs/*.dev.toml` are never silently overridden.

### First-Time Local Secret Setup

1. Generate a random 32-byte encryption master key (64 hex characters):
   ```sh
   node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
   # or: openssl rand -hex 32
   ```
2. Create `.env.local` in the repository root with that key:
   ```env
   JOY_CONNECT_DEV_MASTER_KEY=<your-64-char-hex-key>
   ```
3. Encrypt `.env.local` in place using Varlock's hardware-backed local encryption (Windows Hello / TPM, macOS Secure Enclave, or Linux TPM2 / Secret Service):
   ```sh
   varlock encrypt --file .env.local
   ```
   This replaces the plaintext value with a device-bound `varlock("local:...")` ciphertext.
4. Validate the schema and secret resolution:
   ```sh
   varlock load
   ```

> **Dev Container persistence:** [`.devcontainer/devcontainer.json`](../.devcontainer/devcontainer.json) bind-mounts host `~/.config/varlock` (`0700`) into `/home/dev/.config/varlock` (creating it via `initializeCommand` if missing) so `varlock-local-encrypt` keys survive full container rebuilds.

> **External Secret Managers (Optional):** Instead of local encryption, teams can use official Varlock plugins (`@varlock/1password-plugin`, `@varlock/bitwarden-plugin`, AWS/Azure/GCP/HashiCorp Vault, or macOS `keychain()`) in `.env.schema` or `.env.local`.

### Common Varlock Commands

| Command | Purpose |
| --- | --- |
| `varlock load` | Validate `.env.schema` + `.env.local` and print a redacted configuration summary. |
| `varlock load --format env --compact` | Output resolved `KEY='value'` dotenv lines (used by `varlock: resolve .env`). |
| `varlock load --format shell` | Output shell export statements (`eval "$(varlock load --format shell)"`). |
| `varlock run -- <command>` | Validate, inject secrets into a child process, and redact sensitive values from output. |
| `varlock encrypt --file .env.local` | Encrypt plaintext values in `.env.local` into device-bound ciphertexts. |
| `varlock reveal <VAR>` / `--copy` | Safely inspect a secret in an alternate terminal buffer or copy it to a self-clearing clipboard. |
| `varlock scan` | Scan the repository for accidentally exposed plaintext secrets. |

### Adding New Variables to `.env.schema`

[`.env.schema`](../.env.schema) sets `# @defaultSensitive=false` and `# @defaultRequired=infer` in its header. When adding a new variable:

- Add `# @type=<type>` (such as `string`, `boolean`, `url`, `port`, or `enum(a, b)`) above non-sensitive variables.
- Always annotate secrets, tokens, passwords, or keys with `# @sensitive @required` and leave the value blank (`MY_SECRET=`) so each developer supplies it in `.env.local` or a secret-manager plugin.

### Alternative: Using `fnox` (`fnox.toml` + `age`)

If you prefer `fnox` (`fnox.jdx.dev`) over Varlock—for example, to commit `age`-encrypted ciphertexts or share multi-developer `age` `recipients`—use the root [`fnox.toml`](../fnox.toml) template paired with a gitignored `fnox.local.toml`:

1. **Install `fnox` and `age`:**
   ```sh
   mise use -g fnox age
   # or via Homebrew / Cargo:
   brew install fnox age
   ```
2. **Generate an `age` keypair** (once per machine; keep the private key outside the repo):
   ```sh
   mkdir -p ~/.config/fnox
   age-keygen -o ~/.config/fnox/age.txt
   ```
3. **Configure your `age` recipient in gitignored `fnox.local.toml`** (or add team `recipients` in [`fnox.toml`](../fnox.toml)):
   ```toml
   default_provider = "age"

   [providers.age]
   type = "age"
   recipients = ["age1...your-public-key..."]
   ```
4. **Encrypt your development master key and optional TOML config paths:**
   ```sh
   # Generate a random 32-byte hex key and store it encrypted in fnox.local.toml
   fnox set JOY_CONNECT_DEV_MASTER_KEY --provider age
   # Or import an existing .env / .env.local directly:
   fnox import -i .env.local --provider age
   ```
5. **Verify and run with `fnox`:**
   ```sh
   fnox check --all
   fnox exec -- go run -mod=readonly ./cmd/joy-connect-engine serve
   # Or export to a restricted-permission .env file for VS Code launch.json:
   (umask 077 && fnox export --format env -o .env)
   ```

> **Scope note:** `fnox` encrypts and injects environment variables (such as `JOY_CONNECT_DEV_MASTER_KEY` and `JOY_CONNECT_*` overrides). Runtime `${secret:<name>}` references inside `joy-connect.toml` (for OIDC, LDAP, or connector credentials) continue to be decrypted by Joy Connect's internal AES-256-GCM secrets store once unlocked by the master key.

---

## 4. Running Locally (Step-by-Step)

### Step A: Prepare a Confined Data Directory

On startup, `joy-connect-engine serve` checks that `storage.data_dir` has strict permissions (`0700` on Unix; restricted NTFS DACL on Windows) and initializes `<data_dir>/tmp`.

**Linux / macOS:**

```sh
mkdir -p .devdata
chmod 700 .devdata
```

**Windows (PowerShell):**

```powershell
$dir = (New-Item -ItemType Directory -Force -Path .devdata).FullName
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$sids = @(
  [System.Security.Principal.WindowsIdentity]::GetCurrent().User,
  [System.Security.Principal.SecurityIdentifier]'S-1-5-18',
  [System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
)
foreach ($s in $sids) {
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($s, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -Path $dir -AclObject $acl
```

*(VS Code runs this automatically via the `dev: prepare data dir` task in `.vscode/tasks.json`.)*

### Step B: Start `joy-connect-engine` in Dev Loopback Mode

With `.env.local` (Varlock) or `fnox.local.toml` (`fnox`) configured (see [Section 3](#3-environment--secrets-management-varlock-or-fnox)), start the engine using `varlock run` or `fnox exec` (or via VS Code in [Section 7](#7-vs-code-setup-varlock--fnox-env-secrets)):

```sh
varlock run -- go run -mod=readonly ./cmd/joy-connect-engine serve
# or with fnox:
fnox exec -- go run -mod=readonly ./cmd/joy-connect-engine serve
```

If you prefer not to use Varlock, export the variables manually in your shell:

**Linux / macOS:**

```sh
export CGO_ENABLED=0
export JOY_CONNECT_SERVER_HTTP_LISTEN=127.0.0.1:8443
export JOY_CONNECT_SERVER_HTTP_ALLOW_PLAINTEXT_LOOPBACK=true
export JOY_CONNECT_STORAGE_DATA_DIR=./.devdata
export JOY_CONNECT_STORAGE_SQLITE_PATH=./.devdata/joy-connect.db
export JOY_CONNECT_AUDIT_DB=./.devdata/audit.db
export JOY_CONNECT_SECRETS_PROVIDER=env
export JOY_CONNECT_SECRETS_MASTER_KEY_ENV=JOY_CONNECT_DEV_MASTER_KEY
export JOY_CONNECT_DEV_MASTER_KEY=<your-32-byte-hex-key>
export JOY_CONNECT_LOGGING_LEVEL=debug
export JOY_CONNECT_LOGGING_FORMAT=text

go run -mod=readonly ./cmd/joy-connect-engine serve
```

**Windows (PowerShell):**

```powershell
$env:CGO_ENABLED="0"
$env:JOY_CONNECT_SERVER_HTTP_LISTEN="127.0.0.1:8443"
$env:JOY_CONNECT_SERVER_HTTP_ALLOW_PLAINTEXT_LOOPBACK="true"
$env:JOY_CONNECT_STORAGE_DATA_DIR="./.devdata"
$env:JOY_CONNECT_STORAGE_SQLITE_PATH="./.devdata/joy-connect.db"
$env:JOY_CONNECT_AUDIT_DB="./.devdata/audit.db"
$env:JOY_CONNECT_SECRETS_PROVIDER="env"
$env:JOY_CONNECT_SECRETS_MASTER_KEY_ENV="JOY_CONNECT_DEV_MASTER_KEY"
$env:JOY_CONNECT_DEV_MASTER_KEY="<your-32-byte-hex-key>"
$env:JOY_CONNECT_LOGGING_LEVEL="debug"
$env:JOY_CONNECT_LOGGING_FORMAT="text"

go run -mod=readonly ./cmd/joy-connect-engine serve
```

On first boot with an empty database, the engine prints a one-time `bootstrap_token=...` (valid 15 minutes) to stderr for initial setup. Alternatively, skip the bootstrap setup screen in development by pre-creating an admin user via CLI:

```sh
go run -mod=readonly ./cmd/joy-connect-engine user create \
  --config configs/joy-connect.dev.toml \
  --username admin \
  --password "DevAdmin!ChangeMe1" \
  --role admin

# Or with Varlock env injection (resolves JOY_CONNECT_CONFIG from .env.schema):
varlock run -- go run -mod=readonly ./cmd/joy-connect-engine user create --username admin --password "DevAdmin!ChangeMe1" --role admin
```

### Step C: Run the Web UIs

You can run the UIs in either **fast watch mode** (recommended for frontend work) or **embedded BFF mode** (recommended when testing BFF route policies and embedded assets):

1. **Fast Dev Watch Mode (`web/scripts/dev.mjs`)**:
   - **Designer** (`http://127.0.0.1:5173`): `PORT=5173 varlock run -- node web/scripts/dev.mjs --app=designer`
   - **Viewer** (`http://127.0.0.1:5174`): `PORT=5174 varlock run -- node web/scripts/dev.mjs --app=viewer`
2. **Embedded Go BFF Mode**:
   ```sh
   npm --prefix web run build

   # Terminal 1: Designer BFF on http://127.0.0.1:8444
   varlock run -- go run -mod=readonly ./cmd/joy-connect-designer serve

   # Terminal 2: Viewer BFF on http://127.0.0.1:8445
   varlock run -- go run -mod=readonly ./cmd/joy-connect-viewer serve
   ```

---

## 5. Testing, Benchmarks & CI Quality Gates

All CI gates are defined in [`.github/workflows/ci-release.yml`](../.github/workflows/ci-release.yml) and [`Makefile`](../Makefile).

### Go Checks

```sh
# Format check / apply
gofmt -s -l .
gofmt -s -w .

# Verify module checksums & dependency allow-list against docs/dependencies.md
go mod verify
go run -mod=readonly ./internal/tools/checkdeps -gomod go.mod -deps docs/dependencies.md

# Static build + vet + unit tests
CGO_ENABLED=0 go build -mod=readonly -trimpath ./...
CGO_ENABLED=0 go vet -mod=readonly ./...
CGO_ENABLED=0 go test -mod=readonly -count=1 ./...

# Race detector (note: -race requires CGO enabled on platforms with C toolchain)
go test -mod=readonly -race ./...

# Slim variant tests
CGO_ENABLED=0 go test -mod=readonly -tags slim -count=1 ./internal/script/modules ./internal/version ./cmd/joy-connect-engine

# Staticcheck (CI version 2025.1.1)
staticcheck ./...
```

> **Adding Dependencies**: `internal/tools/checkdeps` enforces a strict module allow-list and OSI license check against [`docs/dependencies.md`](dependencies.md). Any new Go dependency must be documented there with its purpose and license before CI will pass.

### Updating Go Modules (`go.mod`)

From the repository root:

1. **Check available updates** (direct dependencies):
   ```sh
   go list -u -m -f '{{if and (not .Indirect) .Update}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all
   ```
2. **Update modules** (pick one):
   - **Patch releases only:** `go get -u=patch ./...`
   - **Minor & patch updates:** `go get -u ./...`
   - **Single module:** `go get <module>@latest` *(major `v2+` bumps require updating `<module>/vN` import paths in `.go` files first)*
3. **Sync documentation & rebuild WASI guests if needed:**
   - Update every changed direct module version in [`docs/dependencies.md`](dependencies.md) so `make check-deps` passes with zero version drift.
   - `guest.wasm` and `guest_js.wasm` are gitignored and automatically rebuilt by `make vet`, `make test`, and `make build` (or explicitly via `make build-wasm-guests` when `github.com/yuin/gopher-lua` or `github.com/dop251/goja` changes).
4. **Tidy, verify, and audit before committing:**
   ```sh
   go mod tidy && make check-deps vet test test-slim
   go test -mod=readonly -race ./...
   go run golang.org/x/vuln/cmd/govulncheck@latest ./...
   ```
   Always commit **`go.mod`**, **`go.sum`**, and **`docs/dependencies.md`** together.

### Coverage Thresholds

CI enforces minimum package coverage gates:

- **90%**: `internal/store/sqlite`, `internal/secrets`, `internal/auth`, `internal/authz`, `internal/audit`
- **85%**: `internal/config`, `internal/flows`, `internal/api`, `internal/guibff`, `internal/datatype/*`, `internal/connector/*`, `internal/mllpproxy`, `internal/script`, `internal/script/modules`, `internal/livestore`, `internal/msglog`, `internal/search`, `internal/vfs`, `internal/ops`, `internal/engine`, `internal/blob`, `internal/connections`, `internal/library`, `internal/httpx`, `internal/dicom`
- **80%**: `cmd/*`, `internal/clock`, `internal/rnd`, `internal/ids`, `internal/errs`, `internal/logging`, `internal/message`, `internal/metrics`, `internal/tools/*`

### Fuzzing, Benchmarks, Interop & SBOM

- **Fuzz targets** (run in nightly CI): `FuzzParseByteSize`, `FuzzParseDuration` (`./internal/config`), `FuzzParseRef` (`./internal/secrets`), `FuzzAuthHeader` (`./internal/auth`), `FuzzJSONBody`, `FuzzCursor` (`./internal/api`), `FuzzImportYAML` (`./internal/flows`).
- **Scale benchmark smoke**: `go run -mod=readonly ./cmd/joy-connect-bench all --quick --json --check-targets`
- **Container interop suite**: `docker compose -f deploy/interop/compose.yml up -d` followed by `go test -mod=readonly -tags=interop -count=1 -v ./test/interop`. See [Testing, Benchmarks & Container Interop](testing-and-benchmarks.md) for full details.
- **SBOM generation**: `make sbom` generates CycloneDX 1.5 JSON SBOMs (`dist/*.cdx.json`).

---

## 6. Frontend Development (`web/`)

First-time install (with `--ignore-scripts` matching CI):

```sh
npm --prefix web ci --ignore-scripts
```

Available scripts in [`web/package.json`](../web/package.json):

| Command | Purpose |
| --- | --- |
| `npm --prefix web run lint` | Runs [`web/scripts/lint.mjs`](../web/scripts/lint.mjs): forbids `innerHTML`, `outerHTML`, `unsafeHTML`, `document.write`, `eval`, `new Function`, inline `style=`, inline `<script>`, and external `http(s)://` CDN URLs. |
| `npm --prefix web run typecheck` | Runs `tsc --noEmit`. |
| `npm --prefix web run build` | Bundles Designer and Viewer into `cmd/joy-connect-{designer,viewer}/dist/`, checks bundle isolation (e.g., no CodeMirror in Viewer), and enforces the 150 KiB gzip shell budget. |
| `npm --prefix web run verify:bundle` | Runs [`web/scripts/verify-bundle.mjs`](../web/scripts/verify-bundle.mjs): verifies built Designer and Viewer bundles (structure, CSP hygiene, shell budget, isolation). |
| `npm --prefix web run test` | Runs Vitest (`vitest run`) across `packages/**/*.test.ts`, `designer/**/*.test.ts`, `viewer/**/*.test.ts`, and `scripts/**/*.test.ts` (including deterministic SHA-256 build reproducibility). |
| `npm --prefix web run test:watch` | Runs Vitest in interactive watch mode. |
| `npm --prefix web run test:coverage` | Runs Vitest with V8 coverage, enforces per-file thresholds from `web/vitest.config.ts`, and writes `coverage/coverage-summary.json` (formatted by `web/scripts/coverage-summary.mjs`). |
| `npm --prefix web run check` | Runs `lint`, `typecheck`, `build`, `verify:bundle`, and `test:coverage` sequentially. |
| `npm --prefix web run test:e2e` | Runs Playwright accessibility & UI specs under `web/e2e/`. |

### Updating Frontend Packages (`web/package.json`)

From inside `web/`:

1. **Check available updates** (`web/package.json` uses exact pinned versions without `^`/`~`, so `Wanted` equals `Current` and `Latest` shows the newest release including major bumps):
   ```sh
   cd web
   npm outdated
   ```
2. **Update packages** (pick one; always pass `--ignore-scripts` and preserve exact pins):
   - **Single package to latest (exact pin):**
     ```sh
     npm install --save-exact --ignore-scripts <pkg>@latest
     # For devDependencies:
     npm install --save-dev --save-exact --ignore-scripts <pkg>@latest
     ```
   - **All packages to absolute latest (including major versions + updating `package.json`):**
     ```sh
     npx npm-check-updates -u && npm install --ignore-scripts
     ```
     *(Or approve major bumps interactively: `npx npm-check-updates -i`)*
   - **Production `dependencies` only (keep `devDependencies` like `vite`/`typescript` pinned):**
     ```sh
     npx npm-check-updates -u --dep prod && npm install --ignore-scripts
     ```
3. **Sync documentation:**
   - Update every changed package version in [`docs/dependencies.md`](dependencies.md) to match `web/package.json`.
4. **Verify & audit before committing:**
   ```sh
   npm run check
   npm audit --omit=dev --audit-level=high
   ```
   `npm run check` executes `lint`, `typecheck`, `build`, `verify:bundle`, and `test:coverage`. After any major version bump (especially `esbuild`, `typescript`, `lit`, or `vite`/`vitest`), also smoke-test the embedded Go BFF builds (`make build`). Always commit **`web/package.json`**, **`web/package-lock.json`**, and **`docs/dependencies.md`** together because CI runs `npm ci --ignore-scripts`.

---

## 7. VS Code Setup (Varlock / fnox `.env` Secrets)

Shared workspace files live under `.vscode/` alongside [`.env.schema`](../.env.schema) and [`fnox.toml`](../fnox.toml) (complete [Section 3](#3-environment--secrets-management-varlock-or-fnox) first so your local secret file is encrypted and ready):

- [`.vscode/extensions.json`](../.vscode/extensions.json): Recommends Go (`golang.go`), Lit (`runem.lit-plugin`), `@env-spec` (`varlock.env-spec-language`), TOML, YAML, Lua, Playwright, Mermaid preview, Markdownlint, and Docker/Container extensions.
- [`.vscode/tasks.json`](../.vscode/tasks.json): Cross-platform tasks (works on Windows PowerShell, macOS, and Linux without requiring GNU `make`) for:
  - **`varlock: resolve .env`**, **`varlock: check`**, **`varlock: encrypt local`**, **`varlock: clean .env`**: Resolves `.env.schema` + `.env.local` into a gitignored, restricted-permission (`0600` / NTFS ACL, UTF-8 without BOM) `.env` file used by `launch.json`.
  - **`fnox: resolve .env`**, **`fnox: check`**, **`fnox: list`**: Alternative tasks using `fnox export --format env` from [`fnox.toml`](../fnox.toml) + `fnox.local.toml`. Developers preferring `fnox` over Varlock can run `fnox: resolve .env` (or swap `varlock: resolve .env` in `dev: prepare engine` and `dev: prepare bff`).
  - **`dev: prepare data dir`**, **`dev: prepare engine`**, **`dev: prepare bff`**: Ensures `.devdata` permissions, builds `web/` when needed, and refreshes `.env`.
  - Building Go binaries (`go: build all`, `go: build engine (slim)`, `go: build wasm guests`), running tests/vet/`checkdeps`/benchmarks, building/checking/serving `web/`, and managing the `interop` Compose stack.
- [`.vscode/launch.json`](../.vscode/launch.json): Every configuration loads `${workspaceFolder}/.env` via `"envFile"` (no hardcoded secrets in `launch.json`) and sets `"cwd": "${workspaceFolder}"` (or `${workspaceFolder}/web` for Node dev servers):
  - **`Engine: Serve (Dev Loopback)`**: Runs `dev: prepare engine` (`dev: prepare data dir` + `go: build wasm guests` + `varlock: resolve .env`) and launches the engine on `http://127.0.0.1:8443` backed by `.devdata/`.
  - **`Designer BFF: Serve (Dev Loopback)`** & **`Viewer BFF: Serve (Dev Loopback)`**: Run `dev: prepare bff` (`web: build` + `varlock: resolve .env`) and launch on `:8444` and `:8445`.
  - **`MLLP Proxy: Run`**, **`Bench: Quick All`**, **`Go: Debug Current Package Tests`**, **`Web: Designer Dev Server`**, **`Web: Viewer Dev Server`**.
  - **Compound configs**: `Full Stack (Engine + Designer + Viewer BFFs)`, `Engine + Designer Web Dev`, and `Engine + Viewer Web Dev`.

---

## 8. Windows & Cross-Platform Notes

- **Windows NTFS ACLs**: `cmd/joy-connect-engine/hardening_windows.go` verifies that `storage.data_dir` and `master.key` have no DACL entries outside the current user/service SID, `SYSTEM`, `Administrators`, `LOCAL SERVICE`, `NETWORK SERVICE`, or `CREATOR OWNER`. Use the PowerShell ACL command in [Section 4](#4-running-locally-step-by-step) if startup fails with `insecure_ntfs_acl`.
- **TLS Hot Reload**: `SIGHUP` certificate reloading is supported on Unix/Linux (`hardening_unix.go`) and is a no-op on Windows (`hardening_windows.go`).
- **Loopback Plaintext Guard**: Never bind `127.0.0.1` without `allow_plaintext_loopback = true` unless TLS `cert_file`/`key_file` are configured; non-loopback addresses always require TLS.

---

## 9. Creating a Release Tag

Releases are triggered automatically when a `v*` Git tag (SemVer, e.g. `v0.1.0`, `v0.2.0`) is pushed to `origin`, matching `tags: ["v*"]` in [`.github/workflows/ci-release.yml`](../.github/workflows/ci-release.yml).

1. **Sync a clean `main` branch:**
   ```sh
   git checkout main
   git pull --ff-only
   git status
   ```
2. **Check the latest existing tag:**
   ```sh
   git tag --sort=-v:refname | head -n 10
   ```
3. **Create an annotated (or GPG/SSH-signed) release tag:**
   ```sh
   git tag -a v0.2.0 -m "Release v0.2.0"
   # Or, to sign the tag:
   git tag -s v0.2.0 -m "Release v0.2.0"
   ```
4. **Push only the new release tag** (avoid `git push --tags`):
   ```sh
   git push origin v0.2.0
   ```

Pushing a `v*` tag automatically runs the full CI and release pipeline in [`.github/workflows/ci-release.yml`](../.github/workflows/ci-release.yml):
- Frontend checks/build (`web`), Go build/vet/tests/coverage (`fast`), security checks (`security`), and Playwright E2E tests (`e2e`).
- All 6 Trivy-scanned and Cosign-signed container images on `ghcr.io` tagged `:<short-sha>`, `:vX.Y.Z`, and `:latest`.
- Static binaries for `linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, and `darwin/arm64`, plus `joy-connect-mllp-proxy` release `.zip` archives.
- CycloneDX SBOMs, SHA-256 checksums signed with Cosign (`*.sigstore.json`), and a GitHub Release with auto-generated release notes.

> **Deleting a mistaken tag:**
> ```sh
> git tag -d v0.2.0                  # delete locally
> git push origin :refs/tags/v0.2.0  # delete on origin
> ```

---

## 10. Contributor Checklist

- Include SPDX license headers (`// SPDX-License-Identifier: MPL-2.0` for Go/TS/JS; `<!-- SPDX-License-Identifier: MPL-2.0 -->` for Markdown).
- Run `gofmt -s -w .`, `go vet -mod=readonly ./...`, and `go test -mod=readonly -count=1 ./...`.
- If you modified `go.mod`, update [`docs/dependencies.md`](dependencies.md) and pass `checkdeps`.
- If you modified `web/`, run `npm --prefix web run check`, update [`docs/dependencies.md`](dependencies.md) if `web/package.json` changed, and ensure `cmd/joy-connect-{designer,viewer}/dist/` as well as `internal/script/wasmguest/guest.wasm` and `internal/script/wasmguestjs/guest_js.wasm` remain untracked (`.gitignore` ignores generated outputs).
