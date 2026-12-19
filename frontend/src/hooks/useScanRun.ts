import { useCallback, useRef, useState } from "react";
import { scanService, AggregatedResults } from "@/services/scanService";
import type { ScanConfig, ScanEvent, ScanStatus } from "@/types/models";

export type ModuleKey = "authorization" | "recon" | "ports" | "tech" | "cve" | "web" | "web_vulnerabilities" | "ai_analysis";

export interface ScanRunState {
  scanId: string | null;
  status: "idle" | "validating" | "running" | "done" | "error" | "stopped";
  events: ScanEvent[];
  modules: Partial<Record<ModuleKey, "running" | "ok" | "failed">>;
  results: AggregatedResults | null;
  projectId: string | null;
  error: string | null;
  startedAt: number | null;
}

const DATA_EVENTS: Partial<Record<string, ModuleKey>> = {
  recon: "recon",
  ports: "ports",
  tech: "tech",
  cve: "cve",
  web: "web",
  web_vulnerabilities: "web_vulnerabilities",
  ai_analysis: "ai_analysis",
};

const MODULE_START_NAMES: Record<string, ModuleKey> = {
  authorization: "authorization",
  recon: "recon",
  ports: "ports",
  tech: "tech",
  cve: "cve",
  web: "web",
  web_vulnerabilities: "web_vulnerabilities",
  ai_analysis: "ai_analysis",
};

export function useScanRun() {
  const [state, setState] = useState<ScanRunState>({
    scanId: null,
    status: "idle",
    events: [],
    modules: {},
    results: null,
    projectId: null,
    error: null,
    startedAt: null,
  });
  const abortRef = useRef(false);

  const reset = useCallback(() => {
    abortRef.current = false;
    setState({
      scanId: null, status: "idle", events: [], modules: {},
      results: null, projectId: null, error: null, startedAt: null,
    });
  }, []);

  const stop = useCallback(async () => {
    abortRef.current = true;
    const id = state.scanId;
    if (id) {
      try { await scanService.stop(id); } catch { /* surfaced via status poll */ }
    }
  }, [state.scanId]);

  const run = useCallback(async (config: ScanConfig): Promise<boolean> => {
    abortRef.current = false;
    setState({
      scanId: null, status: "validating", events: [], modules: {},
      results: null, projectId: null, error: null, startedAt: Date.now(),
    });
    try {
      const validation = await scanService.validate(config);
      if (!validation.valid) {
        setState((s) => ({
          ...s, status: "error",
          error: validation.authorization?.reason || "Scan configuration rejected by the backend.",
        }));
        return false;
      }
      const started = await scanService.start(config);
      const scanId = started.scan_id;
      setState((s) => ({ ...s, scanId, status: "running" }));

      await scanService.stream(scanId, (event) => {
        setState((s) => {
          const events = [...s.events, event];
          const modules = { ...s.modules };
          const results: AggregatedResults = { ...(s.results || {}) };

          if (event.event === "module_start") {
            const key = MODULE_START_NAMES[String(event.module)];
            if (key) modules[key] = "running";
          } else if (event.event === "module_error") {
            const key = MODULE_START_NAMES[String(event.module)];
            if (key) modules[key] = "failed";
          } else {
            const key = DATA_EVENTS[event.event];
            if (key) {
              modules[key] = "ok";
              // eslint-disable-next-line @typescript-eslint/no-explicit-any
              (results as any)[key] = (event as any).data ?? (event as any)[key];
            }
          }

          let status = s.status;
          let projectId = s.projectId;
          let error = s.error;
          if (event.event === "done") {
            status = "done";
            projectId = (event.project_id as string) || projectId;
          } else if (event.event === "error") {
            status = "error";
            error = String(event.message || "Scan failed on the backend.");
          } else if (event.event === "stopped") {
            status = "stopped";
          }
          return { ...s, events, modules, results, status, projectId, error };
        });
      });

      // Reconcile final state with the backend (covers dropped frames).
      try {
        const finalStatus: ScanStatus = await scanService.status(scanId);
        setState((s) => ({
          ...s,
          status: finalStatus.status === "running" ? s.status : (finalStatus.status as ScanRunState["status"]),
          projectId: finalStatus.project_id || s.projectId,
        }));
      } catch { /* stream already reported the outcome */ }
      return true;
    } catch (err) {
      setState((s) => ({
        ...s,
        status: "error",
        error: err instanceof Error ? err.message : "Unexpected error starting the scan.",
      }));
      return false;
    }
  }, []);

  return { ...state, run, stop, reset };
}
