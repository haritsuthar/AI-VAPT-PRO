import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import VulnerabilityDashboard from "@/components/dashboard/VulnerabilityDashboard";
import { ResultSections, HistoryBlock } from "@/components/results/ResultBlocks";
import { LoadingBlock, ErrorBlock } from "@/components/common/StateBlocks";
import { projectService } from "@/services/projectService";
import type { ProjectDetail, ScanResults, StandardFinding } from "@/types/models";

const ProjectDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [project, setProject] = useState<ProjectDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanIndex, setScanIndex] = useState<number>(-1);
  const [selectedFinding, setSelectedFinding] = useState<StandardFinding | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const detail = await projectService.get(String(id));
      setProject(detail);
      setScanIndex(detail.scans.length - 1); // latest scan by default
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load project.");
    }
  }, [id]);

  useEffect(() => { void load(); }, [load]);

  const scan = project?.scans?.[scanIndex];
  const results: ScanResults | undefined = scan?.results ?? project?.results;

  const findings: StandardFinding[] = [
    ...(results?.web_vulnerabilities?.findings || []),
    ...(results?.web?.findings || []),
  ];

  return (
    <div className="space-y-6">
      {error && <ErrorBlock message={error} onRetry={() => void load()} />}
      {!project && !error && <LoadingBlock label="Loading project…" />}

      {project && (
        <>
          <Card className="border-border/70 bg-card/60">
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle className="text-lg">{project.name}</CardTitle>
                  <CardDescription className="break-all">
                    Target: {project.target} · {project.scan_count} scan(s) ·
                    updated {project.updated_at ? new Date(project.updated_at).toLocaleString() : "—"}
                  </CardDescription>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(["json", "csv", "html", "markdown", "xlsx", "sarif"] as const).map((fmt) => (
                    <Button key={fmt} size="sm" variant="outline" asChild>
                      <a href={projectService.exportUrl(project.id, fmt)} target="_blank" rel="noreferrer">
                        {fmt.toUpperCase()}
                      </a>
                    </Button>
                  ))}
                  <Button size="sm" asChild>
                    <a href={projectService.executivePdfUrl(project.id)} target="_blank" rel="noreferrer">
                      Executive PDF
                    </a>
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Badge variant="outline">status: {project.status}</Badge>
              {Object.entries(project.config || {})
                .filter(([k, v]) => typeof v === "boolean" && v)
                .slice(0, 10)
                .map(([k]) => <Badge key={k} variant="secondary">{k}</Badge>)}
            </CardContent>
          </Card>

          <HistoryBlock
            scans={project.scans}
            selected={scanIndex}
            onSelect={(i) => { setScanIndex(i); setSelectedFinding(null); }}
          />

          {selectedFinding ? (
            <VulnerabilityDashboard findings={findings} />
          ) : (
            <VulnerabilityDashboard
              findings={findings}
              meta={{
                target: project.target,
                scanType: scan?.scan_type,
                aiEngine: results?.ai_analysis?.generated_by,
              }}
              emptyHint="This scan recorded no web findings; other module results are listed below."
            />
          )}

          <ResultSections results={results || {}} onSelectFinding={setSelectedFinding} />

          <p className="text-xs text-muted-foreground">
            <Link className="text-sky-400 hover:underline" to="/projects">← back to projects</Link>
          </p>
        </>
      )}
    </div>
  );
};

export default ProjectDetailPage;
