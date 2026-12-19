import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Database, Bug, Server, Globe, FolderTree, Radar } from "lucide-react";
import { scanService } from "@/services/scanService";
import { LoadingBlock, ErrorBlock, EmptyBlock } from "@/components/common/StateBlocks";
import type { DashboardStats } from "@/types/models";

const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setStats(await scanService.dashboard());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard statistics.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const cards = stats ? [
    { label: "Projects", value: stats.totals.projects, icon: FolderTree },
    { label: "Open ports", value: stats.totals.ports, icon: Server },
    { label: "CVE records", value: stats.totals.cves, icon: Bug },
    { label: "Subdomains", value: stats.totals.subdomains, icon: Globe },
    { label: "Web findings", value: stats.totals.web, icon: Database },
  ] : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold">Assessment Dashboard</h2>
          <p className="text-sm text-muted-foreground">Live statistics aggregated from persisted scan projects.</p>
        </div>
        <Button asChild><Link to="/scan"><Radar className="mr-2 h-4 w-4" /> New scan</Link></Button>
      </div>

      {loading && <LoadingBlock />}
      {error && <ErrorBlock message={error} onRetry={() => void load()} />}

      {stats && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            {cards.map((c) => (
              <Card key={c.label} className="border-border/70 bg-card/60">
                <CardHeader className="pb-1">
                  <CardTitle className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                    <c.icon className="h-4 w-4 text-primary" /> {c.label}
                  </CardTitle>
                </CardHeader>
                <CardContent><p className="text-3xl font-bold">{c.value}</p></CardContent>
              </Card>
            ))}
          </div>

          <Card className="border-border/70 bg-card/60">
            <CardHeader>
              <CardTitle className="text-base">CVE severity distribution</CardTitle>
              <CardDescription>Counts derived from stored advisory records.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {Object.entries(stats.severity || {}).map(([sev, count]) => (
                <Badge key={sev} variant="outline">{sev}: {count}</Badge>
              ))}
              {Object.keys(stats.severity || {}).length === 0 && (
                <p className="text-xs text-muted-foreground">No CVE data recorded yet.</p>
              )}
            </CardContent>
          </Card>

          <Card className="border-border/70 bg-card/60">
            <CardHeader>
              <CardTitle className="text-base">Module usage</CardTitle>
              <CardDescription>Scans that enabled each module.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {Object.entries(stats.module_usage || {}).map(([m, count]) => (
                <Badge key={m} variant="secondary">{m}: {count}</Badge>
              ))}
            </CardContent>
          </Card>

          {(stats.recent_projects || []).length > 0 && (
            <Card className="border-border/70 bg-card/60">
              <CardHeader>
                <CardTitle className="text-base">Recent projects</CardTitle>
                <CardDescription>Latest targets assessed.</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>Name</TableHead><TableHead>Target</TableHead><TableHead>Scans</TableHead><TableHead>Summary</TableHead></TableRow>
                  </TableHeader>
                  <TableBody>
                    {stats.recent_projects.slice(0, 8).map((p) => (
                      <TableRow key={p.id}>
                        <TableCell className="font-medium">
                          <Link className="text-sky-400 hover:underline" to={`/projects/${p.id}`}>{p.name}</Link>
                        </TableCell>
                        <TableCell className="break-all">{p.target}</TableCell>
                        <TableCell>{p.scan_count}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {Object.entries(p.summary || {}).slice(0, 5).map(([k, v]) => `${k}:${v}`).join(" · ")}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </>
      )}

      {stats && (stats.recent_projects || []).length === 0 && (
        <EmptyBlock title="No projects yet" hint="Start your first authorized scan from the New Scan page." />
      )}
    </div>
  );
};

export default DashboardPage;
