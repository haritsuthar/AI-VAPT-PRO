// Thin fetch wrapper: single base URL, uniform error handling, no fake data.

const RAW_BASE =
  (import.meta as ImportMeta & { env?: Record<string, string> }).env?.VITE_API_URL ||
  ""; // same-origin in production (FastAPI serves the built frontend); vite proxies /api in dev

export const API_BASE = RAW_BASE.replace(/\/$/, "");

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function parse(response: Response): Promise<unknown> {
  const text = await response.text();
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return text;
  }
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 20000,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...init,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", ...(init.headers || {}) },
    });
    const body = await parse(response);
    if (!response.ok) {
      const detail =
        (body as { detail?: string } | null)?.detail ||
        `Request failed (${response.status} ${response.statusText})`;
      throw new ApiError(response.status, detail);
    }
    return body as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError(0, "Request timed out while contacting the scan backend.");
    }
    throw new ApiError(0, err instanceof Error ? err.message : "Network error");
  } finally {
    clearTimeout(timer);
  }
}

export function exportUrl(projectId: string, format: "json" | "csv" | "html" | "markdown" | "xlsx" | "sarif"): string {
  return `${API_BASE}/api/exports/scan/${projectId}?format=${format}`;
}

export function executivePdfUrl(projectId: string): string {
  return `${API_BASE}/api/reports/executive/${projectId}/pdf`;
}
