import { apiFetch } from "./api";
import type { ScanConfig, ScanStatus, ScanEvent, DashboardStats, ScanResults } from "@/types/models";

export interface ScanValidation {
  valid: boolean;
  authorization: { authorized: boolean; reason: string; note?: string };
  warnings: { level: string; message: string }[];
}

/** Live per-module payloads streamed during a run — same shape as persisted results. */
export type AggregatedResults = ScanResults;

export const scanService = {
  validate(config: ScanConfig): Promise<ScanValidation> {
    return apiFetch<ScanValidation>("/api/scan/validate", {
      method: "POST",
      body: JSON.stringify(config),
    });
  },

  start(config: ScanConfig): Promise<{ scan_id: string }> {
    return apiFetch<{ scan_id: string }>("/api/scan", {
      method: "POST",
      body: JSON.stringify(config),
    });
  },

  status(scanId: string): Promise<ScanStatus> {
    return apiFetch<ScanStatus>(`/api/scan/${scanId}/status`);
  },

  async stop(scanId: string): Promise<void> {
    await apiFetch(`/api/scan/${scanId}`, { method: "DELETE" });
  },

  dashboard(): Promise<DashboardStats> {
    return apiFetch<DashboardStats>("/api/dashboard");
  },

  /**
   * Stream scan events (SSE). `onEvent` receives every parsed JSON payload.
   * Resolves when the server closes the stream (scan finished).
   */
  async stream(scanId: string, onEvent: (event: ScanEvent) => void): Promise<void> {
    const response = await fetch(`/api/scan/${scanId}/stream`, {
      headers: { Accept: "text/event-stream" },
    });
    if (!response.ok || !response.body) {
      throw new Error(`Unable to open scan stream (HTTP ${response.status}).`);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let sep = buffer.indexOf("\n\n");
      while (sep !== -1) {
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        for (const line of frame.split("\n")) {
          if (line.startsWith("data: ")) {
            try {
              onEvent(JSON.parse(line.slice(6)) as ScanEvent);
            } catch {
              /* ignore malformed frame */
            }
          }
        }
        sep = buffer.indexOf("\n\n");
      }
    }
  },
};
