import React from "react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { AlertTriangle, Shield } from "lucide-react";
import { Badge } from "@/components/ui/badge";

export const LoadingBlock: React.FC<{ label?: string }> = ({ label = "Loading backend data…" }) => (
  <div className="space-y-3" aria-busy="true">
    <Skeleton className="h-8 w-64" />
    <Skeleton className="h-24 w-full" />
    <Skeleton className="h-24 w-full" />
    <p className="text-xs text-muted-foreground">{label}</p>
  </div>
);

export const ErrorBlock: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-8 text-center">
    <AlertTriangle className="h-10 w-10 text-destructive" />
    <p className="max-w-xl text-sm text-foreground/90">{message}</p>
    {onRetry && (
      <Button variant="outline" onClick={onRetry}>Retry</Button>
    )}
  </div>
);

export const EmptyBlock: React.FC<{ title: string; hint?: string }> = ({ title, hint }) => (
  <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border p-10 text-center">
    <Shield className="h-10 w-10 text-muted-foreground" />
    <p className="text-sm font-medium">{title}</p>
    {hint && <p className="max-w-md text-xs text-muted-foreground">{hint}</p>}
  </div>
);

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const cls: Record<string, string> = {
    Critical: "bg-red-500/15 text-red-300 border-red-500/40",
    High: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    Medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
    Low: "bg-blue-500/15 text-blue-300 border-blue-500/40",
    "N/A": "bg-slate-500/15 text-slate-300 border-slate-500/40",
    Info: "bg-slate-500/15 text-slate-300 border-slate-500/40",
  };
  return <Badge variant="outline" className={cls[severity] || cls["N/A"]}>{severity}</Badge>;
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <Badge variant="outline" className={
    status === "confirmed"
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
      : "bg-amber-500/15 text-amber-300 border-amber-500/40"
  }>
    {status}
  </Badge>
);

export const ModuleChip: React.FC<{ label: string; state?: "running" | "ok" | "failed" }> = ({ label, state }) => {
  const cls = state === "ok"
    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
    : state === "running"
      ? "bg-sky-500/15 text-sky-300 border-sky-500/40 animate-pulse"
      : state === "failed"
        ? "bg-red-500/15 text-red-300 border-red-500/40"
        : "bg-slate-500/10 text-slate-400 border-slate-500/30";
  return <Badge variant="outline" className={cls}>{label}</Badge>;
};

export const cvssLabel = (cvss: { score: number | null; source: string }) =>
  cvss?.score == null ? "—" : `${cvss.score} (${cvss.source})`;
