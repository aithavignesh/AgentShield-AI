const LOCAL_HOST_RE = /^(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)$/i;

function isPrivateOrLocalHost(hostname: string): boolean {
  return LOCAL_HOST_RE.test(hostname);
}

export function getApiBase(): string {
  if (typeof window !== "undefined") {
    const override = window.localStorage.getItem("agentshield_api_url");
    if (override && override.trim()) {
      return override.trim().replace(/\/+$/, "");
    }
  }

  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured) {
    if (typeof window !== "undefined") {
      try {
        const parsed = new URL(configured);
        const browserHost = window.location.hostname;
        // If deployed locally or over LAN and NEXT_PUBLIC_API_URL points to a stale/different
        // local/private IP, seamlessly follow the active browser hostname on the configured port.
        if (
          isPrivateOrLocalHost(browserHost) &&
          isPrivateOrLocalHost(parsed.hostname) &&
          parsed.hostname !== browserHost
        ) {
          const port = parsed.port || "8000";
          return `${window.location.protocol}//${browserHost}:${port}`;
        }
      } catch {
        // Fall through to trimmed configured string
      }
    }
    return configured.replace(/\/+$/, "");
  }

  if (typeof window !== "undefined") {
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
  return "http://localhost:8000";
}

export function setApiBaseOverride(url: string | null): void {
  if (typeof window === "undefined") return;
  if (!url || !url.trim()) {
    window.localStorage.removeItem("agentshield_api_url");
  } else {
    window.localStorage.setItem("agentshield_api_url", url.trim().replace(/\/+$/, ""));
  }
}

export function getWebSocketBase(): string {
  return getApiBase().replace(/^http/, "ws");
}

export function getAuthToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("agentshield_token");
}

export function setAuthSession(token: string, user: unknown): void {
  if (typeof window === "undefined") return;
  localStorage.setItem("agentshield_token", token);
  localStorage.setItem("agentshield_user", JSON.stringify(user));
}

export function clearAuthSession(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem("agentshield_token");
  localStorage.removeItem("agentshield_user");
}

export interface BackendHealthStatus {
  healthy: boolean;
  apiUrl: string;
  latencyMs: number;
  service?: string;
  error?: string;
  checkedAt: string;
}

export async function pingBackendHealth(timeoutMs = 5000): Promise<BackendHealthStatus> {
  const apiUrl = getApiBase();
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${apiUrl}/health`, {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    const latencyMs = Math.round(performance.now() - started);
    if (!res.ok) {
      return {
        healthy: false,
        apiUrl,
        latencyMs,
        error: `Gateway returned HTTP ${res.status}`,
        checkedAt: new Date().toISOString(),
      };
    }
    const body = (await res.json()) as { status?: string; service?: string };
    return {
      healthy: body.status === "ok",
      apiUrl,
      latencyMs,
      service: body.service,
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    const latencyMs = Math.round(performance.now() - started);
    const isAbort = err instanceof DOMException && err.name === "AbortError";
    return {
      healthy: false,
      apiUrl,
      latencyMs,
      error: isAbort
        ? `Timed out after ${timeoutMs}ms contacting ${apiUrl}`
        : `Unable to reach backend at ${apiUrl}. Ensure FastAPI is running and CORS allows ${typeof window !== "undefined" ? window.location.origin : "this origin"}.`,
      checkedAt: new Date().toISOString(),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { timeoutMs?: number } = {}
): Promise<T> {
  const token = getAuthToken();
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const base = getApiBase();
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 20000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetch(`${base}${path}`, {
      credentials: options.credentials ?? "include",
      ...options,
      signal: options.signal ?? controller.signal,
      headers,
    });
  } catch (err) {
    const isAbort = err instanceof DOMException && err.name === "AbortError";
    throw new Error(
      isAbort
        ? `Request to ${base}${path} timed out (${timeoutMs / 1000}s). Check if the FastAPI backend is running.`
        : `Backend unreachable at ${base}. Verify the server is running and reload or update the API endpoint.`
    );
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      message = err.detail || err.message || message;
    } catch {
      // ignore json parse failure
    }
    if (res.status === 401 && typeof window !== "undefined") {
      clearAuthSession();
    }
    throw new Error(message);
  }

  return res.json() as Promise<T>;
}

export async function downloadAuditCsv(params: URLSearchParams): Promise<void> {
  const token = getAuthToken();
  const res = await fetch(
    `${getApiBase()}/api/audit/export?${params.toString()}`,
    {
      credentials: "include",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }
  );
  if (!res.ok) {
    throw new Error("Failed to export audit logs CSV.");
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "agentshield_audit_logs.csv";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function downloadSecurityReport(
  range: string,
  format: "csv" | "html"
): Promise<void> {
  const token = getAuthToken();
  const res = await fetch(
    `${getApiBase()}/api/v3/reports/export?range=${encodeURIComponent(range)}&format=${format}`,
    {
      credentials: "include",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }
  );
  if (!res.ok) {
    throw new Error(`Failed to export ${format.toUpperCase()} security report.`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `agentshield_security_report_${range}.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
