// SPDX-License-Identifier: MPL-2.0

import type {
  AdminSessionsListResponse,
  AuditExportRequest,
  AuditListResponse,
  Binding,
  BindingsListResponse,
  BootstrapRequest,
  ChangePasswordRequest,
  ChangePasswordResponse,
  CreateFlowRequest,
  CreateTokenRequest,
  CreateTokenResponse,
  CreateUserRequest,
  FieldError,
  Flow,
  FlowRevisionsResponse,
  FlowsListResponse,
  ImportMirthResponse,
  LoginRequest,
  LoginResponse,
  MeResponse,
  Problem,
  RecoveryCodesResponse,
  RolesListResponse,
  RollbackFlowRequest,
  SessionHistoryResponse,
  SessionsListResponse,
  SystemHealthResponse,
  SystemInfoResponse,
  TOTPConfirmRequest,
  TOTPEnrollResponse,
  TokenListResponse,
  UpdateFlowUIRequest,
  User,
  UsersListResponse,
  ValidateFlowRequest,
  ValidateFlowResponse,
  VerifyReport,
  WebAuthnBeginResponse,
  WebAuthnCredentialView,
} from "./generated.js";

export class ApiError extends Error {
  readonly status: number;
  readonly type: string;
  readonly title: string;
  readonly detail?: string;
  readonly instance?: string;
  readonly requestId?: string;
  readonly errors: FieldError[];

  constructor(prob: Problem) {
    super(prob.detail || prob.title || `HTTP ${prob.status}`);
    this.name = "ApiError";
    this.status = prob.status;
    this.type = prob.type;
    this.title = prob.title;
    this.detail = prob.detail;
    this.instance = prob.instance;
    this.requestId = prob.request_id;
    this.errors = prob.errors ?? [];
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchFn?: typeof fetch;
  getCsrfToken?: () => string;
  setCsrfToken?: (token: string) => void;
  onUnauthorized?: () => void;
  retryDelayMs?: number;
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  rawBody?: string;
  contentType?: string;
  headers?: Record<string, string>;
  idempotencyKey?: string;
  ifMatch?: string;
  signal?: AbortSignal;
  retries?: number;
  etagKey?: string;
}

export class ApiClient {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly getCsrfToken?: () => string;
  private readonly setCsrfToken?: (token: string) => void;
  private readonly onUnauthorized?: () => void;
  private readonly retryDelayMs: number;
  private readonly etags = new Map<string, string>();
  private csrf = "";

  constructor(opts: ApiClientOptions = {}) {
    this.baseUrl = (opts.baseUrl ?? "").replace(/\/+$/, "");
    this.fetchFn = opts.fetchFn ?? ((input, init) => fetch(input, init));
    this.getCsrfToken = opts.getCsrfToken;
    this.setCsrfToken = opts.setCsrfToken;
    this.onUnauthorized = opts.onUnauthorized;
    this.retryDelayMs = opts.retryDelayMs ?? 150;
  }

  getETag(key: string): string | undefined {
    return this.etags.get(key);
  }

  setCSRF(token: string) {
    this.csrf = token;
    this.setCsrfToken?.(token);
  }

  private currentCSRF(): string {
    return this.getCsrfToken?.() || this.csrf;
  }

  async request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const method = (opts.method ?? "GET").toUpperCase();
    const isMutating = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
    const maxRetries = opts.retries ?? (method === "GET" || method === "HEAD" ? 2 : 0);

    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (opts.idempotencyKey) {
      headers["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (opts.ifMatch) {
      headers["If-Match"] = opts.ifMatch;
    }
    if (isMutating) {
      const tok = this.currentCSRF();
      if (tok) {
        headers["X-CSRF-Token"] = tok;
      }
    }

    let payload: string | undefined;
    if (opts.rawBody !== undefined) {
      payload = opts.rawBody;
      if (opts.contentType) {
        headers["Content-Type"] = opts.contentType;
      }
    } else if (opts.body !== undefined) {
      payload = JSON.stringify(opts.body);
      headers["Content-Type"] ??= "application/json";
    }

    let attempt = 0;
    while (true) {
      if (opts.signal?.aborted) {
        throw opts.signal.reason ?? new DOMException("Aborted", "AbortError");
      }
      try {
        const res = await this.fetchFn(this.baseUrl + path, {
          method,
          headers,
          body: payload,
          credentials: "same-origin",
          signal: opts.signal,
        });

        const etag = res.headers.get("ETag");
        if (etag && opts.etagKey) {
          this.etags.set(opts.etagKey, etag);
        }

        if (res.status === 503 && attempt < maxRetries && !opts.signal?.aborted) {
          attempt++;
          await delay(this.retryDelayMs * attempt, opts.signal);
          continue;
        }

        if (res.status === 401) {
          this.onUnauthorized?.();
        }

        if (!res.ok) {
          const ct = res.headers.get("Content-Type") || "";
          if (ct.includes("json")) {
            const prob = (await res.json()) as Problem;
            throw new ApiError(prob);
          }
          const detail = await res.text();
          throw new ApiError({
            type: "about:blank",
            title: res.statusText || "Request failed",
            status: res.status,
            detail,
          });
        }

        if (res.status === 204) {
          return undefined as T;
        }
        const ct = res.headers.get("Content-Type") || "";
        if (ct.includes("yaml") || ct.includes("text/plain") || ct.includes("ndjson") || ct.includes("csv")) {
          return (await res.text()) as T;
        }
        return (await res.json()) as T;
      } catch (err) {
        if (err instanceof ApiError || opts.signal?.aborted) {
          throw err;
        }
        if (attempt < maxRetries) {
          attempt++;
          await delay(this.retryDelayMs * attempt, opts.signal);
          continue;
        }
        throw err;
      }
    }
  }

  async getMe(signal?: AbortSignal): Promise<MeResponse> {
    const me = await this.request<MeResponse>("/api/v1/auth/me", { signal });
    if (me.csrf_token) {
      this.setCSRF(me.csrf_token);
    }
    return me;
  }

  async bootstrap(req: BootstrapRequest): Promise<User> {
    return this.request<User>("/api/v1/auth/bootstrap", {
      method: "POST",
      body: req,
    });
  }

  async login(req: LoginRequest): Promise<LoginResponse> {
    const res = await this.request<LoginResponse>("/api/v1/auth/login", {
      method: "POST",
      body: req,
    });
    if (res.csrf_token) {
      this.setCSRF(res.csrf_token);
    }
    return res;
  }

  async logout(): Promise<void> {
    await this.request<void>("/api/v1/auth/logout", { method: "POST" });
    this.setCSRF("");
  }

  listWebAuthnCredentials(signal?: AbortSignal): Promise<{ items: WebAuthnCredentialView[] }> {
    return this.request<{ items: WebAuthnCredentialView[] }>("/api/v1/me/webauthn/credentials", { signal });
  }

  beginWebAuthnRegistration(): Promise<WebAuthnBeginResponse> {
    return this.request<WebAuthnBeginResponse>("/api/v1/me/webauthn/register/begin", { method: "POST" });
  }

  finishWebAuthnRegistration(challengeId: string, credential: unknown, label?: string): Promise<WebAuthnCredentialView> {
    return this.request<WebAuthnCredentialView>("/api/v1/me/webauthn/register/finish", {
      method: "POST",
      body: { challenge_id: challengeId, label, credential },
    });
  }

  deleteWebAuthnCredential(id: string): Promise<void> {
    return this.request<void>(`/api/v1/me/webauthn/credentials/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  beginWebAuthnLogin(username?: string): Promise<WebAuthnBeginResponse> {
    return this.request<WebAuthnBeginResponse>("/api/v1/auth/webauthn/login/begin", {
      method: "POST",
      body: username ? { username } : {},
    });
  }

  async finishWebAuthnLogin(challengeId: string, credential: unknown): Promise<LoginResponse> {
    const res = await this.request<LoginResponse>("/api/v1/auth/webauthn/login/finish", {
      method: "POST",
      body: { challenge_id: challengeId, credential },
    });
    if (res.csrf_token) {
      this.setCSRF(res.csrf_token);
    }
    return res;
  }

  beginWebAuthnStepUp(): Promise<WebAuthnBeginResponse> {
    return this.request<WebAuthnBeginResponse>("/api/v1/me/webauthn/step-up/begin", { method: "POST" });
  }

  async finishWebAuthnStepUp(challengeId: string, credential: unknown): Promise<{ csrf_token?: string; step_up_at?: string }> {
    const res = await this.request<{ csrf_token?: string; step_up_at?: string }>("/api/v1/me/webauthn/step-up/finish", {
      method: "POST",
      body: { challenge_id: challengeId, credential },
    });
    if (res.csrf_token) {
      this.setCSRF(res.csrf_token);
    }
    return res;
  }

  listFlows(params: { cursor?: string; limit?: number; deployed?: boolean } = {}, signal?: AbortSignal): Promise<FlowsListResponse> {
    const qs = new URLSearchParams();
    if (params.cursor) qs.set("cursor", params.cursor);
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.deployed !== undefined) qs.set("deployed", String(params.deployed));
    const q = qs.toString();
    return this.request<FlowsListResponse>(`/api/v1/flows${q ? `?${q}` : ""}`, { signal });
  }

  getFlow(id: string, signal?: AbortSignal): Promise<Flow> {
    return this.request<Flow>(`/api/v1/flows/${encodeURIComponent(id)}`, {
      signal,
      etagKey: `flow:${id}`,
    });
  }

  createFlow(req: CreateFlowRequest, idempotencyKey?: string): Promise<Flow> {
    return this.request<Flow>("/api/v1/flows", {
      method: "POST",
      body: req,
      idempotencyKey,
    });
  }

  updateFlow(id: string, req: CreateFlowRequest, ifMatch?: string): Promise<Flow> {
    const etag = ifMatch ?? this.getETag(`flow:${id}`) ?? "";
    return this.request<Flow>(`/api/v1/flows/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: req,
      ifMatch: etag,
      etagKey: `flow:${id}`,
    });
  }

  updateFlowUI(id: string, req: UpdateFlowUIRequest, ifMatch: string): Promise<Flow> {
    return this.request<Flow>(`/api/v1/flows/${encodeURIComponent(id)}/ui`, {
      method: "PUT",
      body: req,
      ifMatch,
    });
  }

  deleteFlow(id: string, ifMatch?: string): Promise<void> {
    const etag = ifMatch ?? this.getETag(`flow:${id}`) ?? "";
    return this.request<void>(`/api/v1/flows/${encodeURIComponent(id)}`, {
      method: "DELETE",
      ifMatch: etag,
    });
  }

  validateFlow(req: ValidateFlowRequest): Promise<ValidateFlowResponse> {
    return this.request<ValidateFlowResponse>("/api/v1/flows/validate", {
      method: "POST",
      body: req,
    });
  }

  listFlowRevisions(id: string, signal?: AbortSignal): Promise<FlowRevisionsResponse> {
    return this.request<FlowRevisionsResponse>(`/api/v1/flows/${encodeURIComponent(id)}/revisions`, { signal });
  }

  rollbackFlow(id: string, req: RollbackFlowRequest, ifMatch?: string): Promise<Flow> {
    const etag = ifMatch ?? this.getETag(`flow:${id}`) ?? "";
    return this.request<Flow>(`/api/v1/flows/${encodeURIComponent(id)}/rollback`, {
      method: "POST",
      body: req,
      ifMatch: etag,
      etagKey: `flow:${id}`,
    });
  }

  exportFlowYAML(id: string, signal?: AbortSignal): Promise<string> {
    return this.request<string>(`/api/v1/export/flow/${encodeURIComponent(id)}`, { signal });
  }

  importFlowYAML(yamlBody: string, upsert = false, idempotencyKey?: string): Promise<Flow> {
    return this.request<Flow>(`/api/v1/import/flow${upsert ? "?mode=upsert" : ""}`, {
      method: "POST",
      rawBody: yamlBody,
      contentType: "application/yaml",
      idempotencyKey,
    });
  }

  installDemoFlows(): Promise<{ items: Flow[] }> {
    return this.request<{ items: Flow[] }>("/api/v1/flows/demos", {
      method: "POST",
    });
  }

  importMirthFlow(
    xmlBody: string,
    opts: { language?: "js" | "lua"; dryRun?: boolean; upsert?: boolean } = {},
    idempotencyKey?: string,
  ): Promise<ImportMirthResponse> {
    const qs = new URLSearchParams();
    if (opts.language) qs.set("language", opts.language);
    if (opts.dryRun) qs.set("dry_run", "true");
    if (opts.upsert) qs.set("mode", "upsert");
    const q = qs.toString();
    return this.request<ImportMirthResponse>(`/api/v1/flows/import-mirth${q ? `?${q}` : ""}`, {
      method: "POST",
      rawBody: xmlBody,
      contentType: "application/xml",
      idempotencyKey,
    });
  }

  queryAudit(
    params: {
      limit?: number;
      offset?: number;
      sort_by?: string;
      sort_dir?: "asc" | "desc";
      action?: string;
      flow_id?: string;
      q?: string;
    } = {},
    signal?: AbortSignal,
  ): Promise<AuditListResponse> {
    const qs = new URLSearchParams();
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    if (params.offset !== undefined && params.offset > 0) qs.set("offset", String(params.offset));
    if (params.sort_by) qs.set("sort_by", params.sort_by);
    if (params.sort_dir) qs.set("sort_dir", params.sort_dir);
    if (params.action) qs.set("action", params.action);
    if (params.flow_id) qs.set("flow_id", params.flow_id);
    if (params.q) qs.set("q", params.q);
    const q = qs.toString();
    return this.request<AuditListResponse>(`/api/v1/audit${q ? `?${q}` : ""}`, { signal });
  }

  verifyAudit(fromID = 1): Promise<VerifyReport> {
    return this.request<VerifyReport>("/api/v1/audit/verify", {
      method: "POST",
      body: { from_id: fromID },
    });
  }

  exportAudit(req: AuditExportRequest = {}): Promise<string> {
    return this.request<string>("/api/v1/audit/export", {
      method: "POST",
      body: req,
    });
  }

  async changePassword(req: ChangePasswordRequest): Promise<ChangePasswordResponse> {
    const res = await this.request<ChangePasswordResponse>("/api/v1/me/password", {
      method: "POST",
      body: req,
    });
    if (res.csrf_token) {
      this.setCSRF(res.csrf_token);
    }
    return res;
  }

  listMySessions(signal?: AbortSignal): Promise<SessionsListResponse> {
    return this.request<SessionsListResponse>("/api/v1/me/sessions", { signal });
  }

  revokeMySession(id: string): Promise<void> {
    return this.request<void>(`/api/v1/me/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  beginTOTPEnrollment(): Promise<TOTPEnrollResponse> {
    return this.request<TOTPEnrollResponse>("/api/v1/me/mfa/totp", {
      method: "POST",
    });
  }

  async confirmTOTPEnrollment(code: string): Promise<RecoveryCodesResponse> {
    const body: TOTPConfirmRequest = { code };
    const res = await this.request<RecoveryCodesResponse>("/api/v1/me/mfa/totp/confirm", {
      method: "POST",
      body,
    });
    if (res.csrf_token) {
      this.setCSRF(res.csrf_token);
    }
    return res;
  }

  disableTOTP(): Promise<void> {
    return this.request<void>("/api/v1/me/mfa/totp", {
      method: "DELETE",
    });
  }

  listMyTokens(signal?: AbortSignal): Promise<TokenListResponse> {
    return this.request<TokenListResponse>("/api/v1/me/tokens", { signal });
  }

  createMyToken(req: CreateTokenRequest, idempotencyKey?: string): Promise<CreateTokenResponse> {
    return this.request<CreateTokenResponse>("/api/v1/me/tokens", {
      method: "POST",
      body: req,
      idempotencyKey,
    });
  }

  revokeMyToken(id: string): Promise<void> {
    return this.request<void>(`/api/v1/me/tokens/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  private buildSessionHistoryQuery(
    input:
      | number
      | { limit?: number; offset?: number; sort_by?: string; sort_dir?: "asc" | "desc"; q?: string },
    defaultLimit: number,
  ): string {
    const params = typeof input === "number" ? { limit: input } : input;
    const qs = new URLSearchParams();
    const lim = params.limit ?? defaultLimit;
    qs.set("limit", String(lim));
    if (params.offset !== undefined && params.offset > 0) qs.set("offset", String(params.offset));
    if (params.sort_by) qs.set("sort_by", params.sort_by);
    if (params.sort_dir) qs.set("sort_dir", params.sort_dir);
    if (params.q) qs.set("q", params.q);
    return qs.toString();
  }

  listMySessionHistory(
    params:
      | number
      | { limit?: number; offset?: number; sort_by?: string; sort_dir?: "asc" | "desc"; q?: string } = 100,
    signal?: AbortSignal,
  ): Promise<SessionHistoryResponse> {
    const q = this.buildSessionHistoryQuery(params, 100);
    return this.request<SessionHistoryResponse>(`/api/v1/me/session-history?${q}`, {
      signal,
    });
  }

  listAllSessions(signal?: AbortSignal): Promise<AdminSessionsListResponse> {
    return this.request<AdminSessionsListResponse>("/api/v1/sessions", { signal });
  }

  revokeAnySession(id: string): Promise<void> {
    return this.request<void>(`/api/v1/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  listSessionHistory(
    params:
      | number
      | { limit?: number; offset?: number; sort_by?: string; sort_dir?: "asc" | "desc"; q?: string } = 200,
    signal?: AbortSignal,
  ): Promise<SessionHistoryResponse> {
    const q = this.buildSessionHistoryQuery(params, 200);
    return this.request<SessionHistoryResponse>(`/api/v1/sessions/history?${q}`, {
      signal,
    });
  }

  listUsers(signal?: AbortSignal): Promise<UsersListResponse> {
    return this.request<UsersListResponse>("/api/v1/users", { signal });
  }

  createUser(req: CreateUserRequest): Promise<User> {
    return this.request<User>("/api/v1/users", { method: "POST", body: req });
  }

  deleteUser(id: string): Promise<void> {
    return this.request<void>(`/api/v1/users/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  disableUser(id: string): Promise<void> {
    return this.request<void>(`/api/v1/users/${encodeURIComponent(id)}/disable`, { method: "POST" });
  }

  enableUser(id: string): Promise<void> {
    return this.request<void>(`/api/v1/users/${encodeURIComponent(id)}/enable`, { method: "POST" });
  }

  unlockUser(id: string): Promise<void> {
    return this.request<void>(`/api/v1/users/${encodeURIComponent(id)}/unlock`, { method: "POST" });
  }

  revokeUserSessions(id: string): Promise<void> {
    return this.request<void>(`/api/v1/users/${encodeURIComponent(id)}/revoke-sessions`, { method: "POST" });
  }

  listRoles(signal?: AbortSignal): Promise<RolesListResponse> {
    return this.request<RolesListResponse>("/api/v1/roles", { signal });
  }

  getUserBindings(id: string, signal?: AbortSignal): Promise<BindingsListResponse> {
    return this.request<BindingsListResponse>(`/api/v1/users/${encodeURIComponent(id)}/bindings`, { signal });
  }

  putUserBindings(id: string, bindings: Array<Pick<Binding, "role_name" | "scope_kind" | "scope_value" | "flow_ids">>): Promise<BindingsListResponse> {
    return this.request<BindingsListResponse>(`/api/v1/users/${encodeURIComponent(id)}/bindings`, {
      method: "PUT",
      body: { bindings },
    });
  }

  getSystemInfo(signal?: AbortSignal): Promise<SystemInfoResponse> {
    return this.request<SystemInfoResponse>("/api/v1/system/info", { signal });
  }

  getSystemHealth(signal?: AbortSignal): Promise<SystemHealthResponse> {
    return this.request<SystemHealthResponse>("/api/v1/system/health", { signal });
  }

  async reportClientError(payload: ClientErrorRequest): Promise<void> {
    try {
      await this.request<void>("/api/v1/client-errors", {
        method: "POST",
        body: payload,
      });
    } catch {
      // Never cascade client telemetry errors into the UI.
    }
  }

  // ---- M1/M2 Runtime Lifecycle, Live Messages, Script Lint/Test, Libraries & Lookups ----

  deployFlow(id: string): Promise<FlowRuntimeStatus> {
    return this.request<FlowRuntimeStatus>(`/api/v1/flows/${encodeURIComponent(id)}/deploy`, { method: "POST" });
  }

  undeployFlow(id: string): Promise<void> {
    return this.request<void>(`/api/v1/flows/${encodeURIComponent(id)}/undeploy`, { method: "POST" });
  }

  startFlow(id: string): Promise<FlowRuntimeStatus> {
    return this.request<FlowRuntimeStatus>(`/api/v1/flows/${encodeURIComponent(id)}/start`, { method: "POST" });
  }

  stopFlow(id: string): Promise<FlowRuntimeStatus> {
    return this.request<FlowRuntimeStatus>(`/api/v1/flows/${encodeURIComponent(id)}/stop`, { method: "POST" });
  }

  pauseFlow(id: string): Promise<FlowRuntimeStatus> {
    return this.request<FlowRuntimeStatus>(`/api/v1/flows/${encodeURIComponent(id)}/pause`, { method: "POST" });
  }

  listFlowStatuses(signal?: AbortSignal): Promise<{ items?: FlowRuntimeStatus[] }> {
    return this.request<{ items?: FlowRuntimeStatus[] }>("/api/v1/flows/status", { signal });
  }

  getFlowStatus(id: string, signal?: AbortSignal): Promise<FlowRuntimeStatus> {
    return this.request<FlowRuntimeStatus>(`/api/v1/flows/${encodeURIComponent(id)}/status`, { signal });
  }

  listFlowMessages(
    flowId: string,
    params: {
      status?: string;
      message_type?: string;
      meta_key?: string;
      meta_value?: string;
      after_id?: number;
      limit?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<MessagesListResponse> {
    const qs = new URLSearchParams();
    if (params.status) qs.set("status", params.status);
    if (params.message_type) qs.set("message_type", params.message_type);
    if (params.meta_key) qs.set("meta_key", params.meta_key);
    if (params.meta_value) qs.set("meta_value", params.meta_value);
    if (params.after_id) qs.set("after_id", String(params.after_id));
    if (params.limit) qs.set("limit", String(params.limit));
    const q = qs.toString();
    return this.request<MessagesListResponse>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages${q ? `?${q}` : ""}`,
      { signal },
    );
  }

  getFlowMessage(
    flowId: string,
    messageId: number,
    opts: { includeContent?: boolean; reason?: string; signal?: AbortSignal } = {},
  ): Promise<MessageDetail> {
    const qs = opts.includeContent ? "?include_content=true" : "";
    const headers: Record<string, string> = {};
    if (opts.reason) {
      headers["X-Access-Reason"] = opts.reason;
    }
    return this.request<MessageDetail>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${encodeURIComponent(String(messageId))}${qs}`,
      { headers, signal: opts.signal },
    );
  }

  reprocessFlowMessage(flowId: string, messageId: number, reason?: string): Promise<SubmitResult> {
    const headers: Record<string, string> = {};
    const trimmed = reason?.trim();
    if (trimmed) {
      headers["X-Access-Reason"] = trimmed;
    }
    return this.request<SubmitResult>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${encodeURIComponent(String(messageId))}/reprocess`,
      { method: "POST", headers },
    );
  }

  retryMessageNode(flowId: string, messageId: number, nodeId: string): Promise<void> {
    return this.request<void>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${encodeURIComponent(String(messageId))}/nodes/${encodeURIComponent(nodeId)}/retry`,
      { method: "POST" },
    );
  }

  resolveMessageNode(flowId: string, messageId: number, nodeId: string): Promise<void> {
    return this.request<void>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${encodeURIComponent(String(messageId))}/nodes/${encodeURIComponent(nodeId)}/resolve`,
      { method: "POST" },
    );
  }

  lintScript(req: LintScriptRequest): Promise<LintScriptResponse> {
    return this.request<LintScriptResponse>("/api/v1/scripts/lint", { method: "POST", body: req });
  }

  testScript(req: TestScriptRequest): Promise<TestScriptResponse> {
    return this.request<TestScriptResponse>("/api/v1/scripts/test", { method: "POST", body: req });
  }

  listLibraries(signal?: AbortSignal): Promise<{ items?: LibraryRecord[] }> {
    return this.request<{ items?: LibraryRecord[] }>("/api/v1/libraries", { signal });
  }

  createLibrary(req: { name: string; description?: string; code: string }): Promise<LibraryRecord> {
    return this.request<LibraryRecord>("/api/v1/libraries", { method: "POST", body: req });
  }

  updateLibrary(id: string, req: { description?: string; code: string }): Promise<LibraryRecord> {
    return this.request<LibraryRecord>(`/api/v1/libraries/${encodeURIComponent(id)}`, { method: "PUT", body: req });
  }

  publishLibrary(id: string): Promise<LibraryRecord> {
    return this.request<LibraryRecord>(`/api/v1/libraries/${encodeURIComponent(id)}/publish`, { method: "POST" });
  }

  deleteLibrary(id: string): Promise<void> {
    return this.request<void>(`/api/v1/libraries/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  listLookups(signal?: AbortSignal): Promise<{ items?: LookupTableRecord[] }> {
    return this.request<{ items?: LookupTableRecord[] }>("/api/v1/lookups", { signal });
  }

  putLookup(name: string, req: { description?: string; entries: Record<string, string> }): Promise<LookupTableRecord> {
    return this.request<LookupTableRecord>(`/api/v1/lookups/${encodeURIComponent(name)}`, { method: "PUT", body: req });
  }

  deleteLookup(name: string): Promise<void> {
    return this.request<void>(`/api/v1/lookups/${encodeURIComponent(name)}`, { method: "DELETE" });
  }

  searchFlowMessages(
    flowId: string,
    query: Omit<SearchQueryRequest, "flow_id">,
    opts?: { reason?: string },
  ): Promise<SearchResponse> {
    const headers: Record<string, string> = {};
    if (opts?.reason?.trim()) {
      headers["X-Access-Reason"] = opts.reason.trim();
    }
    return this.request<SearchResponse>(`/api/v1/flows/${encodeURIComponent(flowId)}/search`, {
      method: "POST",
      body: { ...query, flow_id: flowId },
      headers,
    });
  }

  tombstoneMessage(
    flowId: string,
    messageId: number,
    req: TombstoneRequest,
    idempotencyKey?: string,
  ): Promise<TombstoneResponse> {
    return this.request<TombstoneResponse>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${messageId}/tombstone`,
      {
        method: "POST",
        body: req,
        idempotencyKey,
      },
    );
  }

  listStorageFiles(flowId?: string): Promise<{ items?: StorageFileRecord[] }> {
    const qs = flowId ? `?flow_id=${encodeURIComponent(flowId)}` : "";
    return this.request<{ items?: StorageFileRecord[] }>(`/api/v1/storage/files${qs}`);
  }

  triggerStorageFlush(req?: StorageFlushRequest): Promise<StorageFlushResponse> {
    return this.request<StorageFlushResponse>("/api/v1/storage/flush", {
      method: "POST",
      body: req ?? {},
    });
  }

  triggerStorageCompact(req: StorageCompactRequest): Promise<StorageCompactResponse> {
    return this.request<StorageCompactResponse>("/api/v1/storage/compact", {
      method: "POST",
      body: req,
    });
  }

  triggerStorageRescan(req?: { flow_id?: string }): Promise<{ rescanned_files: number }> {
    return this.request<{ rescanned_files: number }>("/api/v1/storage/rescan", {
      method: "POST",
      body: req ?? {},
    });
  }

  listSecrets(): Promise<{ items?: SecretMetadataRecord[] }> {
    return this.request<{ items?: SecretMetadataRecord[] }>("/api/v1/secrets");
  }

  putSecret(req: PutSecretRequest): Promise<{ name: string; stored: boolean }> {
    return this.request<{ name: string; stored: boolean }>("/api/v1/secrets", {
      method: "POST",
      body: req,
    });
  }

  deleteSecret(name: string): Promise<void> {
    return this.request<void>(`/api/v1/secrets/${encodeURIComponent(name)}`, { method: "DELETE" });
  }

  listApprovals(status?: string): Promise<{ items?: ApprovalRecord[] }> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.request<{ items?: ApprovalRecord[] }>(`/api/v1/approvals${qs}`);
  }

  createApproval(req: CreateApprovalRequest): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>("/api/v1/approvals", {
      method: "POST",
      body: req,
    });
  }

  approveRequest(id: string, note: string): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>(`/api/v1/approvals/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: { note },
    });
  }

  rejectRequest(id: string, note: string): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>(`/api/v1/approvals/${encodeURIComponent(id)}/reject`, {
      method: "POST",
      body: { note },
    });
  }

  listAlertRules(): Promise<{ items?: AlertRuleRecord[] }> {
    return this.request<{ items?: AlertRuleRecord[] }>("/api/v1/alerts/rules");
  }

  createAlertRule(req: CreateAlertRuleRequest): Promise<AlertRuleRecord> {
    return this.request<AlertRuleRecord>("/api/v1/alerts/rules", {
      method: "POST",
      body: req,
    });
  }

  deleteAlertRule(id: string): Promise<void> {
    return this.request<void>(`/api/v1/alerts/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  listAlertEvents(status?: string, signal?: AbortSignal): Promise<{ items?: AlertEventRecord[] }> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.request<{ items?: AlertEventRecord[] }>(`/api/v1/alerts/events${qs}`, { signal });
  }

  ackAlertEvent(id: string): Promise<AlertEventRecord> {
    return this.request<AlertEventRecord>(`/api/v1/alerts/events/${encodeURIComponent(id)}/ack`, {
      method: "POST",
      body: {},
    });
  }

  listConnections(): Promise<{ items?: ConnectionProfileRecord[] }> {
    return this.request<{ items?: ConnectionProfileRecord[] }>("/api/v1/connections");
  }

  upsertConnection(profile: UpsertConnectionRequest): Promise<ConnectionProfileRecord> {
    return this.request<ConnectionProfileRecord>("/api/v1/connections", {
      method: "POST",
      body: profile,
    });
  }

  deleteConnection(name: string): Promise<void> {
    return this.request<void>(`/api/v1/connections/${encodeURIComponent(name)}`, { method: "DELETE" });
  }

  testConnection(name: string): Promise<ConnectionTestResult> {
    return this.request<ConnectionTestResult>(`/api/v1/connections/${encodeURIComponent(name)}/test`, {
      method: "POST",
      body: {},
    });
  }

  listGrants(flowId?: string, profileName?: string): Promise<{ items?: ConnectionGrantRecord[] }> {
    const qs = new URLSearchParams();
    if (flowId) qs.set("flow_id", flowId);
    if (profileName) qs.set("profile_name", profileName);
    const q = qs.toString();
    return this.request<{ items?: ConnectionGrantRecord[] }>(`/api/v1/grants${q ? `?${q}` : ""}`);
  }

  requestGrant(req: CreateGrantRequest): Promise<ConnectionGrantRecord> {
    return this.request<ConnectionGrantRecord>("/api/v1/grants", {
      method: "POST",
      body: req,
    });
  }

  approveGrant(id: string): Promise<ConnectionGrantRecord> {
    return this.request<ConnectionGrantRecord>(`/api/v1/grants/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: {},
    });
  }

  deleteGrant(id: string): Promise<void> {
    return this.request<void>(`/api/v1/grants/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  listLibraryVersions(prefix?: string): Promise<{ items?: LibraryVersionRecord[] }> {
    const qs = prefix ? `?prefix=${encodeURIComponent(prefix)}` : "";
    return this.request<{ items?: LibraryVersionRecord[] }>(`/api/v1/library-versions${qs}`);
  }

  saveLibraryVersion(req: SaveLibraryVersionRequest): Promise<LibraryVersionRecord> {
    return this.request<LibraryVersionRecord>("/api/v1/library-versions", {
      method: "POST",
      body: req,
    });
  }

  publishLibraryVersion(name: string, version: string): Promise<LibraryVersionRecord> {
    return this.request<LibraryVersionRecord>(
      `/api/v1/library-versions/${encodeURIComponent(name)}/${encodeURIComponent(version)}/publish`,
      { method: "POST", body: {} },
    );
  }

  testLibraryVersion(name: string, version: string, mocks?: Record<string, unknown>): Promise<LibraryTestResult> {
    return this.request<LibraryTestResult>(
      `/api/v1/library-versions/${encodeURIComponent(name)}/${encodeURIComponent(version)}/test`,
      { method: "POST", body: { mocks } },
    );
  }

  deleteLibraryVersion(name: string, version: string): Promise<void> {
    return this.request<void>(
      `/api/v1/library-versions/${encodeURIComponent(name)}/${encodeURIComponent(version)}`,
      { method: "DELETE" },
    );
  }

  deleteLibraryAllVersions(name: string): Promise<void> {
    return this.request<void>(
      `/api/v1/library-versions/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    );
  }

  getDicomConformance(): Promise<DicomConformanceRecord> {
    return this.request<DicomConformanceRecord>("/api/v1/dicom/conformance");
  }

  listConnectors(kind?: string): Promise<{ items?: ConnectorDescriptorRecord[] }> {
    const qs = kind ? `?kind=${encodeURIComponent(kind)}` : "";
    return this.request<{ items?: ConnectorDescriptorRecord[] }>(`/api/v1/connectors${qs}`);
  }

  getConnectorSchema(type: string, kind?: string): Promise<ConnectorDescriptorRecord> {
    const qs = kind ? `?kind=${encodeURIComponent(kind)}` : "";
    return this.request<ConnectorDescriptorRecord>(`/api/v1/connectors/${encodeURIComponent(type)}/schema${qs}`);
  }

  listDataTypes(): Promise<{ items?: DataTypeDescriptorRecord[] }> {
    return this.request<{ items?: DataTypeDescriptorRecord[] }>("/api/v1/datatypes");
  }

  listWorkspaces(): Promise<{ items?: WorkspaceRecord[] }> {
    return this.request<{ items?: WorkspaceRecord[] }>("/api/v1/workspaces");
  }

  createWorkspace(req: UpsertWorkspaceRequest): Promise<WorkspaceRecord> {
    return this.request<WorkspaceRecord>("/api/v1/workspaces", { method: "POST", body: req });
  }

  updateWorkspace(id: string, req: UpsertWorkspaceRequest): Promise<WorkspaceRecord> {
    return this.request<WorkspaceRecord>(`/api/v1/workspaces/${encodeURIComponent(id)}`, { method: "PUT", body: req });
  }

  deleteWorkspace(id: string): Promise<void> {
    return this.request<void>(`/api/v1/workspaces/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  createFlowLink(req: CreateFlowLinkRequest): Promise<FlowLinkResponse> {
    return this.request<FlowLinkResponse>("/api/v1/flow-links", { method: "POST", body: req });
  }

  deleteFlowLink(id: string): Promise<void> {
    return this.request<void>(`/api/v1/flow-links/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  getRelatedMessages(flowId: string, mid: number): Promise<RelatedMessagesResponse> {
    return this.request<RelatedMessagesResponse>(
      `/api/v1/flows/${encodeURIComponent(flowId)}/messages/${encodeURIComponent(String(mid))}/related`,
    );
  }

  startDebugSession(flowId: string, req: StartDebugSessionRequest): Promise<DebugSessionView> {
    return this.request<DebugSessionView>(`/api/v1/flows/${encodeURIComponent(flowId)}/debug/sessions`, {
      method: "POST",
      body: req,
    });
  }

  startLibraryDebugSession(req: StartLibraryDebugSessionRequest): Promise<DebugSessionView> {
    return this.request<DebugSessionView>("/api/v1/debug/library-sessions", {
      method: "POST",
      body: req,
    });
  }

  getDebugSession(sid: string, signal?: AbortSignal): Promise<DebugSessionView> {
    return this.request<DebugSessionView>(`/api/v1/debug/sessions/${encodeURIComponent(sid)}`, { signal });
  }

  stopDebugSession(sid: string): Promise<DebugSessionView> {
    return this.request<DebugSessionView>(`/api/v1/debug/sessions/${encodeURIComponent(sid)}`, {
      method: "DELETE",
    });
  }

  updateDebugBreakpoints(sid: string, breakpoints: BreakpointTarget[]): Promise<DebugSessionView> {
    return this.request<DebugSessionView>(`/api/v1/debug/sessions/${encodeURIComponent(sid)}/breakpoints`, {
      method: "PUT",
      body: { breakpoints },
    });
  }

  sendDebugCommand(sid: string, command: DebugCommand): Promise<DebugSessionView> {
    return this.request<DebugSessionView>(`/api/v1/debug/sessions/${encodeURIComponent(sid)}/command`, {
      method: "POST",
      body: { command },
    });
  }

  evalDebugExpression(sid: string, expression: string): Promise<DebugEvalResponse> {
    return this.request<DebugEvalResponse>(`/api/v1/debug/sessions/${encodeURIComponent(sid)}/eval`, {
      method: "POST",
      body: { expression },
    });
  }

}

export interface FlowStats {
  flow_id: string;
  received: number;
  filtered: number;
  sent: number;
  queued: number;
  errored: number;
  updated_at_ns?: number;
}

export interface StatsBucket {
  ts_ns: number;
  received: number;
  filtered: number;
  sent: number;
  errored: number;
}

export interface FlowRuntimeStatus {
  flow_id: string;
  name: string;
  revision: number;
  state: "STOPPED" | "STARTING" | "STARTED" | "PAUSED" | "DEGRADED" | "STOPPING" | string;
  last_error?: string;
  deployed_at_ns?: number;
  started_at_ns?: number;
  stats: FlowStats;
  lifetime_stats?: FlowStats;
  history?: StatsBucket[];
  nodes?: Record<string, string>;
}

export interface MessageNodeEvent {
  node_id: string;
  node_kind: string;
  node_seq: number;
  status: string;
  metadata?: Record<string, string>;
}

export interface MessageProcessedEvent {
  flow_id: string;
  message_id: number;
  ts_ns: number;
  source_node_id: string;
  message_type?: string;
  status: string;
  nodes?: MessageNodeEvent[];
}

export interface MessageSummary {
  flow_id: string;
  message_id: number;
  received_at_ns: number;
  source_node_id: string;
  inbound_type: string;
  message_type?: string;
  status: string;
  reprocess_of?: number;
  node_count?: number;
  metadata?: Record<string, unknown>;
}

export interface MessagesListResponse {
  items?: MessageSummary[];
}

export interface MessageNodeRecord {
  flow_id: string;
  message_id: number;
  node_id: string;
  node_kind: string;
  node_seq: number;
  status: string;
  attempts?: number;
  send_attempts?: number;
  max_attempts: number;
  error_text?: string;
  created_at_ns: number;
  updated_at_ns: number;
  metadata?: Record<string, unknown>;
  maps?: Record<string, Record<string, string>>;
  content?: Record<string, string>;
}

export interface MessageDetail {
  envelope: MessageSummary;
  nodes: MessageNodeRecord[];
}

export interface SubmitResult {
  message_id: number;
  status: string;
  ack_code?: string;
  ack_bytes?: string;
}

export interface LintScriptRequest {
  kind: string;
  language?: string;
  code: string;
  metadata_schema?: Record<string, string>;
}

export interface LintScriptFinding {
  line: number;
  col?: number;
  severity: string;
  code: string;
  message: string;
}

export interface LintScriptResponse {
  valid: boolean;
  findings?: LintScriptFinding[];
}

export interface TestScriptRequest {
  kind: string;
  language?: string;
  code: string;
  inbound_type: string;
  outbound_type?: string;
  payload: string;
  metadata_schema?: Record<string, string>;
}

export interface TestScriptResponse {
  accepted?: boolean;
  output?: string;
  response_status?: string;
  metadata?: Record<string, unknown>;
  flow_map?: Record<string, unknown>;
  logs?: unknown[];
  error?: string;
}

export interface LibraryRecord {
  id: string;
  name: string;
  language?: string;
  description?: string;
  code: string;
  draft_version: number;
  published_version: number;
  published_hash?: string;
  updated_at_ns: number;
}

export interface LookupTableRecord {
  name: string;
  description?: string;
  entries: Record<string, string>;
  version: number;
  updated_at_ns: number;
}

export type SearchMetaOp =
  | "eq"
  | "in"
  | "gt"
  | "ge"
  | "lt"
  | "le"
  | "between"
  | "contains"
  | "prefix"
  | "not_null"
  | "is_null";

export interface SearchMetaValue {
  type: "string" | "int" | "double" | "bool" | "timestamp";
  null?: boolean;
  s?: string;
  i?: number;
  f?: number;
}

export interface SearchMetaPred {
  field: string;
  op: SearchMetaOp;
  values?: Array<SearchMetaValue | string | number | boolean>;
  ignore_case?: boolean;
}

export interface SearchPayloadPred {
  stage: string;
  contains: string;
  case_insensitive?: boolean;
}

export interface SearchQueryRequest {
  flow_id: string;
  from_ns?: number;
  to_ns?: number;
  status?: string[];
  connector?: string[];
  message_type?: string[];
  min_message_id?: number;
  max_message_id?: number;
  min_original_message_id?: number;
  max_original_message_id?: number;
  min_send_attempts?: number;
  max_send_attempts?: number;
  has_error?: boolean;
  has_attachment?: boolean;
  preds?: SearchMetaPred[];
  pred_logic?: "and" | "or";
  payload?: SearchPayloadPred;
  payloads?: SearchPayloadPred[];
  sort_by?: string;
  direction?: "desc" | "asc";
  limit?: number;
  cursor?: string;
  group_by_message?: boolean;
  skip_count?: boolean;
  project?: string[];
}

export interface SearchResultRow {
  flow_id: string;
  message_id: number;
  original_message_id?: number;
  node_seq: number;
  node_id: string;
  node_kind: string;
  node_name: string;
  ts_ns: number;
  completed_ts_ns?: number;
  status: string;
  message_type?: string;
  send_attempts?: number;
  error_text?: string;
  ack_code?: string;
  has_attachment?: boolean;
  source: "live" | "archive";
  metadata?: Record<string, unknown>;
  payloads?: Record<string, string>;
}

export interface SearchStats {
  live_rows: number;
  files_considered: number;
  files_pruned_time: number;
  files_pruned_status: number;
  files_pruned_field: number;
  files_pruned_bloom: number;
  files_pruned_trigram: number;
  files_opened: number;
  rows_matched_meta: number;
  rows_matched_payload: number;
  elapsed_ns: number;
}

export interface SearchResponse {
  rows: SearchResultRow[];
  next_cursor?: string;
  total_messages?: number;
  truncated?: boolean;
  metadata_keys?: string[];
  stats: SearchStats;
}

export interface TombstoneRequest {
  node_id?: string;
  reason: string;
}

export interface TombstoneResponse {
  tombstoned: boolean;
  message_id: number;
}

export interface StorageFileRecord {
  file_id: string;
  flow_id: string;
  path: string;
  rows: number;
  messages?: number;
  size_bytes: number;
  min_ts: number;
  max_ts: number;
  enc_key_id?: number | string;
}

export interface StorageFlushRequest {
  flow_id?: string;
  batch_size?: number;
}

export interface StorageFlushResult {
  messages_flushed: number;
  rows_written: number;
  file?: StorageFileRecord;
}

export interface StorageFlushResponse {
  results: StorageFlushResult[];
}

export interface StorageCompactRequest {
  flow_id: string;
  max_source_files?: number;
}

export interface StorageCompactResponse {
  compacted_files: number;
  rows_kept: number;
  rows_purged: number;
}

export interface SecretMetadataRecord {
  name: string;
  key_id: string;
  description?: string;
  created_at_ns: number;
  updated_at_ns: number;
  updated_by?: string;
}

export interface PutSecretRequest {
  name: string;
  value: string;
  description?: string;
}

export interface ApprovalRecord {
  id: string;
  action: string;
  resource_kind: string;
  resource_id?: string;
  reason?: string;
  status: string;
  requested_by: string;
  decided_by?: string;
  decision_note?: string;
  created_at_ns: number;
  expires_at_ns: number;
}

export interface CreateApprovalRequest {
  action: string;
  resource_kind?: string;
  resource_id?: string;
  reason?: string;
}

export interface AlertRuleRecord {
  id: string;
  name: string;
  flow_id?: string;
  condition_type: string;
  threshold: number;
  window_seconds: number;
  cooldown_seconds: number;
  severity: string;
  webhook_url?: string;
  enabled: boolean;
  created_by?: string;
  created_at_ns: number;
  updated_at_ns: number;
}

export interface CreateAlertRuleRequest {
  name: string;
  flow_id?: string;
  condition_type: string;
  threshold: number;
  window_seconds?: number;
  cooldown_seconds?: number;
  severity?: string;
  webhook_url?: string;
  enabled?: boolean;
}

export interface AlertEventRecord {
  id: string;
  rule_id: string;
  rule_name: string;
  flow_id?: string;
  severity: string;
  message: string;
  value: number;
  status: string;
  acked_by?: string;
  acked_at_ns?: number;
  fired_at_ns: number;
}

export interface ConnectionProfileRecord {
  name: string;
  kind: string;
  description?: string;
  enabled: boolean;
  config: Record<string, unknown>;
  revision: number;
  created_at_ns: number;
  updated_at_ns: number;
  updated_by?: string;
}

export interface UpsertConnectionRequest {
  name: string;
  kind: string;
  description?: string;
  enabled: boolean;
  config: Record<string, unknown>;
}

export interface ConnectionTestResult {
  profile: string;
  kind: string;
  ok: boolean;
  latency_ms: number;
  message: string;
  details?: Record<string, string>;
}

export interface ConnectionGrantRecord {
  id: string;
  flow_id: string;
  profile_name: string;
  capabilities: string[];
  requested_by?: string;
  approved_by: string;
  created_at_ns: number;
}

export interface CreateGrantRequest {
  flow_id: string;
  profile_name: string;
  capabilities: string[];
}

export interface LibraryVersionRecord {
  id: string;
  library_id: string;
  name: string;
  kind: string;
  language?: string;
  version: string;
  code: string;
  test_code?: string;
  doc?: string;
  published: boolean;
  sha256: string;
  created_at_ns: number;
  created_by?: string;
  read_only?: boolean;
}

export interface SaveLibraryVersionRequest {
  name: string;
  kind?: string;
  language?: string;
  version: string;
  code: string;
  test_code?: string;
  doc?: string;
}

export interface LibraryTestResult {
  name: string;
  version: string;
  passed: boolean;
  duration_ms: number;
  error?: string;
}

export interface DicomConformanceRecord {
  product_name: string;
  implementation_class_uid: string;
  implementation_version: string;
  default_max_pdu_length: number;
  supported_sop_classes: string[];
  supported_transfer_syntaxes: string[];
  supported_character_sets: string[];
  supported_dimse_operations: string[];
}

export interface ConnectorFieldOptionRecord {
  value: unknown;
  label: string;
}

export interface ConnectorFieldConditionRecord {
  field: string;
  values: unknown[];
}

export interface ConnectorFieldSchemaRecord {
  name: string;
  type: string;
  label: string;
  required?: boolean;
  default?: unknown;
  enum?: string[];
  options?: ConnectorFieldOptionRecord[];
  group?: string;
  help?: string;
  profile_type?: string;
  visible_when?: ConnectorFieldConditionRecord[];
  warning_when?: ConnectorFieldConditionRecord[];
  warning_message?: string;
}

export interface ConnectorDescriptorRecord {
  type: string;
  kind: "input" | "internal" | "output" | string;
  label: string;
  category: string;
  description: string;
  default_inbound_type?: string;
  default_outbound_type?: string;
  defaults?: Record<string, unknown>;
  fields: ConnectorFieldSchemaRecord[];
}

export interface DataTypeDescriptorRecord {
  type: string;
  label: string;
  description: string;
  inbound_defaults?: Record<string, unknown>;
  inbound_fields: ConnectorFieldSchemaRecord[];
  outbound_defaults?: Record<string, unknown>;
  outbound_fields: ConnectorFieldSchemaRecord[];
}

export interface WorkspaceRecord {
  id: string;
  name: string;
  owner: string;
  shared: boolean;
  layout: Record<string, unknown>;
  revision: number;
  updated_at: string;
}

export interface UpsertWorkspaceRequest {
  name: string;
  shared: boolean;
  layout: Record<string, unknown>;
}

export interface CreateFlowLinkRequest {
  from: string;
  to: string;
  writer_node_id?: string;
  writer_name?: string;
  ack_mode?: string;
  ensure_target_reader: boolean;
}

export interface FlowLinkResponse {
  link_id: string;
  from_flow_id: string;
  from_revision: number;
  to_flow_id: string;
  to_revision: number;
  writer_node_id: string;
  target_reader_id?: string;
}

export interface RelatedMessageEntry {
  flow_id: string;
  flow_name: string;
  message_id: number;
  correlation_id: string;
  status: string;
  received_at_ns: number;
}

export interface RelatedMessagesResponse {
  correlation_id: string;
  items: RelatedMessageEntry[];
}

export interface ClientErrorRequest {
  app?: string;
  route: string;
  code?: string;
  message: string;
}

export type DebugCommand = "continue" | "step_over" | "step_into" | "step_out" | "pause" | "stop";

export interface BreakpointTarget {
  scope: "flow" | "node" | "edge" | "library";
  node_id?: string;
  edge_from?: string;
  edge_to?: string;
  role: string;
  line: number;
  condition?: string;
  enabled: boolean;
}

export interface DebugStackFrame {
  level: number;
  function: string;
  source: string;
  scope: string;
  node_id?: string;
  edge_from?: string;
  edge_to?: string;
  role: string;
  line: number;
}

export interface DebugVariable {
  name: string;
  type: string;
  value: unknown;
}

export interface DebugNodeTrace {
  node_id: string;
  node_name?: string;
  node_kind: string;
  role: string;
  status: string;
  output_preview?: string;
  metadata?: Record<string, string>;
  error?: string;
}

export interface DebugPauseSnapshot {
  target: BreakpointTarget;
  call_stack: DebugStackFrame[];
  locals: DebugVariable[];
  upvalues: DebugVariable[];
  flow_map?: Record<string, unknown>;
  node_map?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  logs?: Array<{ Level?: string; Message?: string; Time?: string; level?: string; message?: string; time?: string }>;
  message_raw?: string;
  message_type?: string;
  reason?: string;
}

export interface DebugSessionView {
  id: string;
  flow_id: string;
  state: "running" | "paused" | "completed" | "error" | "stopped" | string;
  input_node_id: string;
  paused?: DebugPauseSnapshot;
  trace?: DebugNodeTrace[];
  breakpoints: BreakpointTarget[];
  final_outputs?: Record<string, string>;
  error?: string;
  created_at: string;
  updated_at: string;
}

export interface StartDebugSessionRequest {
  spec?: Record<string, unknown>;
  input_node_id?: string;
  inbound_type?: string;
  payload: string;
  source_map?: Record<string, string>;
  flow_map?: Record<string, unknown>;
  breakpoints?: BreakpointTarget[];
  stop_on_entry?: boolean;
}

export interface StartLibraryDebugSessionRequest {
  name: string;
  version?: string;
  language?: string;
  code?: string;
  harness_code: string;
  breakpoints?: BreakpointTarget[];
  stop_on_entry?: boolean;
}

export interface DebugEvalResponse {
  type: string;
  value?: unknown;
  error?: string;
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(t);
        reject(signal.reason ?? new Error("aborted"));
      },
      { once: true },
    );
  });
}
