import { createHmac, randomUUID } from "node:crypto";

export class AgentShieldError extends Error {}
export class AgentShieldAuthError extends AgentShieldError {}
export class AgentShieldUnavailableError extends AgentShieldError {}
export class AgentShieldValidationError extends AgentShieldError {}
export class AgentShieldReplayError extends AgentShieldError {}
export class AgentShieldBlockedError extends AgentShieldError {
  constructor(message: string, public readonly result: GatewayDecisionResult) {
    super(message);
  }
}

export interface DataSourceItem {
  source_id?: string;
  source_type?: string;
  source_label?: string;
  source_url?: string;
  content?: string;
  trust_classification?: string;
  sensitivity_classification?: string;
  parent_ids?: string[];
  processing_step?: string;
}

export interface ToolCallContext {
  user_request: string;
  session_id?: string;
  data_sources?: DataSourceItem[];
  influencing_text?: string;
  parent_provenance_ids?: string[];
}

export interface GatewayDecisionResult {
  decision: "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL";
  action_id?: string;
  tool_call_id?: string;
  approval_request_id?: string;
  executed: boolean;
  execution_status: string;
  execution_result?: Record<string, unknown> | null;
  execution_capability_token?: string | null;
  reason: string;
  risk_level?: string;
  risk_score?: number;
  audit_reference?: string;
  provenance_ids?: string[];
  request_signed?: boolean;
  [key: string]: unknown;
}

export interface ClientOptions {
  baseUrl: string;
  apiKey: string;
  agentId?: string;
  timeoutMs?: number;
  raiseOnBlock?: boolean;
  signRequests?: boolean;
  useShortLivedToken?: boolean;
  tokenTtlSeconds?: number;
  fetchImpl?: typeof fetch;
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeysDeep((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

export class AgentShieldClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly raiseOnBlock: boolean;
  private readonly signRequests: boolean;
  private readonly useShortLivedToken: boolean;
  private readonly tokenTtlSeconds: number;
  private readonly fetchImpl: typeof fetch;
  private cachedAgentId = "";
  private shortLivedToken = "";
  private shortLivedTokenExp = 0;

  constructor(options: ClientOptions) {
    if (!options.baseUrl?.trim()) {
      throw new AgentShieldValidationError("baseUrl is required.");
    }
    if (!options.apiKey?.trim()) {
      throw new AgentShieldAuthError("apiKey is required.");
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey.trim();
    this.cachedAgentId = options.agentId ?? "";
    this.timeoutMs = options.timeoutMs ?? 15000;
    this.raiseOnBlock = Boolean(options.raiseOnBlock);
    this.signRequests = Boolean(options.signRequests);
    this.useShortLivedToken = Boolean(options.useShortLivedToken);
    this.tokenTtlSeconds = options.tokenTtlSeconds ?? 300;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async mintShortLivedToken(ttlSeconds?: number, scopes?: string[]): Promise<Record<string, unknown>> {
    const ts = (Date.now() / 1000).toFixed(3);
    const data = await this.request<Record<string, unknown>>(
      "POST",
      "/api/v2/gateway/token",
      { ttl_seconds: ttlSeconds ?? this.tokenTtlSeconds, ...(scopes?.length ? { scopes } : {}) },
      {
        "X-Agent-API-Key": this.apiKey,
        "X-Request-Timestamp": ts,
        "Content-Type": "application/json",
      }
    );
    if (typeof data.agent_token === "string") {
      this.shortLivedToken = data.agent_token;
      this.shortLivedTokenExp = Number(data.expires_at ?? 0);
    }
    return data;
  }

  private buildHeaders(reqHash?: string, requestId?: string): Record<string, string> {
    const ts = (Date.now() / 1000).toFixed(3);
    const useToken = Boolean(
      this.useShortLivedToken &&
      this.shortLivedToken &&
      this.shortLivedTokenExp - Math.floor(Date.now() / 1000) >= 15
    );
    const secretVal = useToken ? this.shortLivedToken : this.apiKey;
    const headers: Record<string, string> = {
      [useToken ? "X-Agent-Token" : "X-Agent-API-Key"]: secretVal,
      "X-Request-Timestamp": ts,
      "Content-Type": "application/json",
    };
    if (this.signRequests && reqHash && requestId) {
      const sig = createHmac("sha256", secretVal)
        .update(`${ts}:${requestId}:${reqHash}`)
        .digest("hex");
      headers["X-Request-Signature"] = `sha256=${sig}`;
    }
    return headers;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: extraHeaders ?? this.buildHeaders(),
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const text = await resp.text();
      let parsed: Record<string, unknown> = {};
      try {
        parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
      } catch {
        parsed = { detail: text };
      }

      if (resp.status === 401 || resp.status === 403) {
        throw new AgentShieldAuthError(String(parsed.detail ?? "Gateway authentication failed."));
      }
      if (resp.status === 409) {
        throw new AgentShieldReplayError(String(parsed.detail ?? "Replay protection rejected request."));
      }
      if (resp.status === 400 || resp.status === 422) {
        throw new AgentShieldValidationError(String(parsed.detail ?? "Invalid gateway payload."));
      }
      if (resp.status >= 500) {
        throw new AgentShieldUnavailableError(
          `Gateway returned ${resp.status} (fail-closed execution denied).`
        );
      }
      return parsed as T;
    } catch (err) {
      if (err instanceof AgentShieldError) throw err;
      throw new AgentShieldUnavailableError(
        `AgentShield gateway unreachable (fail-closed, execution denied): ${String(err)}`
      );
    } finally {
      clearTimeout(timer);
    }
  }

  async getHealth(): Promise<Record<string, unknown>> {
    return this.request("GET", "/api/v2/gateway/health");
  }

  async getAgentProfile(agentId: string): Promise<Record<string, unknown>> {
    const profile = await this.request<Record<string, unknown>>("GET", `/api/v2/gateway/agent/${agentId}`);
    if (typeof profile.id === "string") {
      this.cachedAgentId = profile.id;
    }
    return profile;
  }

  async getActionStatus(actionId: string): Promise<Record<string, unknown>> {
    if (!actionId?.trim()) {
      throw new AgentShieldValidationError("actionId is required.");
    }
    return this.request("GET", `/api/v2/gateway/tool-call/${encodeURIComponent(actionId.trim())}/status`);
  }

  async listMcpTools(): Promise<Array<Record<string, unknown>>> {
    const res = await this.request<Record<string, unknown>>("POST", "/mcp", {
      jsonrpc: "2.0",
      id: randomUUID(),
      method: "tools/list",
      params: {},
    });
    if (res.error) {
      throw new AgentShieldValidationError(String((res.error as Record<string, unknown>).message ?? "MCP tools/list error"));
    }
    const result = (res.result ?? {}) as Record<string, unknown>;
    return Array.isArray(result.tools) ? (result.tools as Array<Record<string, unknown>>) : [];
  }

  async callMcpTool(params: {
    name: string;
    arguments?: Record<string, unknown>;
    context?: ToolCallContext;
  }): Promise<Record<string, unknown>> {
    if (!params.name?.trim()) {
      throw new AgentShieldValidationError("MCP tool name is required.");
    }
    const args: Record<string, unknown> = { ...(params.arguments ?? {}) };
    if (params.context) {
      args._agentshield = params.context;
    }
    const res = await this.request<Record<string, unknown>>("POST", "/mcp", {
      jsonrpc: "2.0",
      id: randomUUID(),
      method: "tools/call",
      params: { name: params.name.trim(), arguments: args },
    });
    if (res.error) {
      throw new AgentShieldValidationError(String((res.error as Record<string, unknown>).message ?? "MCP tools/call error"));
    }
    return (res.result ?? {}) as Record<string, unknown>;
  }

  async executeTool(params: {
    toolName: string;
    operation?: string;
    arguments?: Record<string, unknown>;
    context: ToolCallContext;
    requestId?: string;
    idempotencyKey?: string;
  }): Promise<GatewayDecisionResult> {
    return this.submitToolAction("/api/v2/gateway/tool-call", params);
  }

  async evaluateTool(params: {
    toolName: string;
    operation?: string;
    arguments?: Record<string, unknown>;
    context: ToolCallContext;
    requestId?: string;
  }): Promise<GatewayDecisionResult> {
    return this.submitToolAction("/api/v2/gateway/evaluate", params);
  }

  async scanToolOutput(params: {
    toolName: string;
    outputText: string;
    sourceType?: string;
    sessionId?: string;
  }): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v2/gateway/scan-tool-output", {
      tool_name: params.toolName,
      output_text: params.outputText,
      source_type: params.sourceType ?? "TOOL_OUTPUT",
      session_id: params.sessionId,
    });
  }

  async requestHandoff(params: {
    targetAgentId: string;
    userRequest: string;
    toolName: string;
    operation?: string;
    arguments?: Record<string, unknown>;
    parentProvenanceIds?: string[];
    influencingText?: string;
    sessionId?: string;
  }): Promise<GatewayDecisionResult> {
    return this.request("POST", "/api/v2/gateway/agent-handoff", {
      target_agent_id: params.targetAgentId,
      user_request: params.userRequest,
      tool_name: params.toolName,
      operation: params.operation,
      arguments: params.arguments ?? {},
      parent_provenance_ids: params.parentProvenanceIds ?? [],
      influencing_text: params.influencingText ?? "",
      session_id: params.sessionId,
    });
  }

  private async submitToolAction(
    endpoint: string,
    params: {
      toolName: string;
      operation?: string;
      arguments?: Record<string, unknown>;
      context: ToolCallContext;
      requestId?: string;
      idempotencyKey?: string;
    }
  ): Promise<GatewayDecisionResult> {
    if (!params.toolName?.trim()) {
      throw new AgentShieldValidationError("toolName cannot be empty.");
    }
    const reqId = params.requestId ?? randomUUID();
    const args = params.arguments ?? {};
    let reqHash: string | undefined;
    if (this.signRequests && this.cachedAgentId) {
      const { createHash } = await import("node:crypto");
      const raw = JSON.stringify(
        sortKeysDeep({
          tool_name: params.toolName.trim(),
          operation: params.operation ?? params.toolName.trim(),
          arguments: args,
          policy_version: 1,
          agent_id: this.cachedAgentId,
        })
      );
      reqHash = createHash("sha256").update(raw).digest("hex");
    }

    if (this.useShortLivedToken) {
      const nowSec = Math.floor(Date.now() / 1000);
      if (!this.shortLivedToken || this.shortLivedTokenExp - nowSec < 15) {
        await this.mintShortLivedToken();
      }
    }

    const result = await this.request<GatewayDecisionResult>(
      "POST",
      endpoint,
      {
        request_id: reqId,
        idempotency_key: params.idempotencyKey ?? null,
        tool_name: params.toolName.trim(),
        operation: params.operation ?? null,
        arguments: args,
        context: {
          user_request: params.context.user_request,
          session_id: params.context.session_id ?? null,
          data_sources: params.context.data_sources ?? [],
          influencing_text: params.context.influencing_text ?? "",
          parent_provenance_ids: params.context.parent_provenance_ids ?? [],
        },
      },
      this.buildHeaders(reqHash, reqId)
    );

    if (this.raiseOnBlock && result.decision === "BLOCK") {
      throw new AgentShieldBlockedError(
        `Tool '${params.toolName}' blocked by AgentShield: ${result.reason}`,
        result
      );
    }
    return result;
  }

  /**
   * Wrap a local handler so it ONLY executes when AgentShield returns ALLOW.
   */
  guardTool<TOut = unknown>(
    toolName: string,
    operation: string | undefined,
    localHandler: (args: Record<string, unknown>) => Promise<TOut> | TOut
  ) {
    return async (
      args: Record<string, unknown>,
      context: ToolCallContext
    ): Promise<GatewayDecisionResult & { localOutput?: TOut }> => {
      const evalRes = await this.evaluateTool({ toolName, operation, arguments: args, context });
      if (evalRes.decision !== "ALLOW") {
        return evalRes;
      }
      const localOutput = await localHandler(args);
      return { ...evalRes, executed: true, localOutput };
    };
  }

  /**
   * Intercept OpenAI ChatCompletions/Responses `tool_calls` payloads via AgentShield Gateway.
   */
  async handleOpenAIToolCall<TOut = unknown>(params: {
    toolCall: { function?: { name?: string; arguments?: string | Record<string, unknown> }; name?: string; arguments?: string | Record<string, unknown> };
    context: ToolCallContext;
    localHandler?: (args: Record<string, unknown>) => Promise<TOut> | TOut;
  }): Promise<GatewayDecisionResult & { localOutput?: TOut }> {
    const fn = params.toolCall.function ?? params.toolCall;
    const rawName = (fn.name ?? "").trim();
    if (!rawName) {
      throw new AgentShieldValidationError("OpenAI toolCall missing function name.");
    }
    let parsedArgs: Record<string, unknown> = {};
    if (typeof fn.arguments === "string") {
      parsedArgs = fn.arguments.trim() ? (JSON.parse(fn.arguments) as Record<string, unknown>) : {};
    } else if (fn.arguments && typeof fn.arguments === "object") {
      parsedArgs = fn.arguments;
    }
    if (params.localHandler) {
      return this.guardTool(rawName, undefined, params.localHandler)(parsedArgs, params.context);
    }
    return this.executeTool({ toolName: rawName, arguments: parsedArgs, context: params.context });
  }

  /**
   * Build a Vercel AI SDK / LangChain.js compatible guarded tool executor.
   */
  asLangChainToolExecutor<TOut = unknown>(params: {
    toolName: string;
    operation?: string;
    description?: string;
    localHandler: (args: Record<string, unknown>) => Promise<TOut> | TOut;
  }) {
    const guarded = this.guardTool(params.toolName, params.operation, params.localHandler);
    return {
      name: `${params.toolName}_${params.operation ?? "exec"}`,
      description: params.description ?? `AgentShield-protected ${params.toolName}.${params.operation ?? "exec"}`,
      execute: async (args: Record<string, unknown>, context: ToolCallContext) => guarded(args, context),
    };
  }
}
