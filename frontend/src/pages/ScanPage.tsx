import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import TargetSpecificationPanel from "@/components/dashboard/TargetSpecificationPanel";
import VulnerabilityDashboard from "@/components/dashboard/VulnerabilityDashboard";
import { ResultSections } from "@/components/results/ResultBlocks";
import { ModuleChip } from "@/components/common/StateBlocks";
import { scanService } from "@/services/scanService";
import { useScanRun } from "@/hooks/useScanRun";
import type { ScanConfig, StandardFinding } from "@/types/models";

const MODULE_LABELS: [string, string][] = [
  ["authorization", "Authorization"],
  ["recon", "Recon"],
  ["ports", "Ports"],
  ["tech", "Tech"],
  ["cve", "CVE"],
  ["web", "Web (quick)"],
  ["web_vulnerabilities", "Web suite"],
  ["ai_analysis", "AI analysis"],
];

const ScanPage: React.FC = () => {
  const scan = useScanRun();
  const [validationWarnings, setValidationWarnings] = useState<{ level: string; message: string }[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<StandardFinding | null>(null);

  const progress = useMemo(() => {
    const total = MODULE_LABELS.length;
    const done = Object.values(scan.modules).filter((s) => s === "ok" || s === "failed").length;
    return Math.min(100, Math.round((done / total) * 100));
  }, [scan.modules]);

  const logLines = scan.events
    .filter((e) => e.event === "progress" || e.event === "module_start" || e.event === "module_error"
                || e.event === "start" || e.event === "done" || e.event === "error" || e.event === "stopped")
    .slice(-14);

  const allFindings: StandardFinding[] = useMemo(() => [
    ...(scan.results?.web_vulnerabilities?.findings || []),
    ...(scan.results?.web?.findings || []),
  ], [scan.results]);

  const handleStart = async (config: ScanConfig) => {
    setSelectedFinding(null);
    setValidationWarnings([]);
    try {
      const validation = await scanService.validate(config);
      setValidationWarnings(validation.warnings || []);
    } catch {
      setValidationWarnings([]); // run() surfaces hard failures
    }
    await scan.run(config);
  };

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(320px,420px)_1fr]">
      <TargetSpecificationPanel
        busy={scan.status === "running" || scan.status === "validating"}
        status={scan.status === "validating" ? "Validating configuration…" : scan.status}
        progress={progress}
        warnings={validationWarnings}
        onStart={(cfg) => void handleStart(cfg)}
        onStop={() => void scan.stop()}
      />

      <div className="space-y-6">
        {scan.error && (
          <Card className="border-destructive/40 bg-destructive/10">
            <CardContent className="pt-4 text-sm">{scan.error}</CardContent>
          </Card>
        )}

        {(scan.status === "running" || scan.status === "validating" || scan.status === "done") && (
          <Card className="border-border/70 bg-card/60">
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Live scan stream</CardTitle>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {MODULE_LABELS.map(([key, label]) => (
                  <ModuleChip key={key} label={label}
                    state={scan.modules[key as keyof typeof scan.modules] as "running" | "ok" | "failed" | undefined} />
                ))}
                <Badge variant="outline">events: {scan.events.length}</Badge>
                {scan.scanId && <Badge variant="outline" className="break-all">id: {scan.scanId.slice(0, 8)}…</Badge>}
              </div>
            </CardHeader>
            <CardContent>
              <div className="max-h-56 space-y-1 overflow-y-auto rounded-md border border-border/60 bg-muted/20 p-2 font-mono text-[11px] leading-relaxed">
                {logLines.length === 0 && <p className="text-muted-foreground">Waiting for backend events…</p>}
                {logLines.map((e, i) => (
                  <p key={i} className={
                    e.event === "module_error" || e.event === "error" ? "text-red-300"
                      : e.event === "done" ? "text-emerald-300"
                        : e.event === "module_start" ? "text-sky-300" : "text-muted-foreground"
                  }>
                    [{e.event}] {String(e.message || e.module || e.target || "")}
                  </p>
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {scan.status === "done" && scan.projectId && (
          <Card className="border-emerald-500/40 bg-emerald-500/5">
            <CardContent className="flex flex-wrap items-center justify-between gap-3 pt-4 text-sm">
              <span>Scan persisted. Full history and exports are available on the project page.</span>
              <Button asChild><Link to={`/projects/${scan.projectId}`}>Open project</Link></Button>
            </CardContent>
          </Card>
        )}

        {selectedFinding ? (
          <VulnerabilityDashboard findings={allFindings} />
        ) : (
          <VulnerabilityDashboard
            findings={allFindings}
            meta={{
              target: scan.results?.recon?.domain || undefined,
              scanType: scan.status === "idle" ? undefined : "live scan",
              aiEngine: scan.results?.ai_analysis?.generated_by,
            }}
            emptyHint="Start an authorized scan — the dashboard renders only backend-recorded findings."
          />
        )}

        {(scan.results && Object.keys(scan.results).length > 0) && (
          <ResultSections results={scan.results} onSelectFinding={setSelectedFinding} />
        )}
      </div>
    </div>
  );
};

export default ScanPage;
