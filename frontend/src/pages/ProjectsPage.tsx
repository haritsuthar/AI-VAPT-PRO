import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { FolderTree, Pencil, Trash2 } from "lucide-react";
import { projectService } from "@/services/projectService";
import { LoadingBlock, ErrorBlock, EmptyBlock } from "@/components/common/StateBlocks";
import type { ProjectSummaryRow } from "@/types/models";

const ProjectsPage: React.FC = () => {
  const [rows, setRows] = useState<ProjectSummaryRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const load = useCallback(async () => {
    setError(null);
    try {
      setRows(await projectService.list());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects.");
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const applyRename = async (id: string) => {
    if (!renameValue.trim()) { setRenaming(null); return; }
    try { await projectService.rename(id, renameValue.trim()); await load(); } catch (e) {
      setError(e instanceof Error ? e.message : "Rename failed.");
    } finally { setRenaming(null); }
  };

  const remove = async (id: string) => {
    try { await projectService.remove(id); await load(); } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="flex items-center gap-2 text-xl font-bold"><FolderTree className="h-5 w-5 text-primary" /> Projects</h2>
        <p className="text-sm text-muted-foreground">Persisted assessment targets with scan history.</p>
      </div>

      {error && <ErrorBlock message={error} onRetry={() => void load()} />}
      {rows === null && !error && <LoadingBlock label="Loading projects…" />}

      {rows && rows.length === 0 && (
        <EmptyBlock title="No projects yet" hint="Completed scans are persisted here with full history and exports." />
      )}

      {rows && rows.length > 0 && (
        <Card className="border-border/70 bg-card/60">
          <CardHeader><CardTitle className="text-base">{rows.length} project(s)</CardTitle></CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead><TableHead>Target</TableHead><TableHead>Scans</TableHead>
                  <TableHead>Modules</TableHead><TableHead>Summary</TableHead><TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="font-medium">
                      {renaming === p.id ? (
                        <div className="flex gap-1">
                          <input
                            className="rounded border border-border bg-background px-1 text-xs"
                            value={renameValue}
                            onChange={(e) => setRenameValue(e.target.value)}
                            onKeyDown={(e) => e.key === "Enter" && void applyRename(p.id)}
                          />
                          <Button size="sm" onClick={() => void applyRename(p.id)}>Save</Button>
                        </div>
                      ) : (
                        <Link className="text-sky-400 hover:underline" to={`/projects/${p.id}`}>{p.name}</Link>
                      )}
                    </TableCell>
                    <TableCell className="break-all">{p.target}</TableCell>
                    <TableCell>{p.scan_count}</TableCell>
                    <TableCell className="text-xs">
                      {Object.entries(p.modules || {}).filter(([, v]) => v).map(([k]) => k).join(", ") || "—"}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {Object.entries(p.summary || {}).slice(0, 6).map(([k, v]) => `${k}:${v}`).join(" · ")}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex gap-1">
                        <Button size="sm" variant="outline" title="Rename"
                          onClick={() => { setRenaming(p.id); setRenameValue(p.name); }}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button size="sm" variant="destructive" title="Delete" onClick={() => void remove(p.id)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
};

export default ProjectsPage;
