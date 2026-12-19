import React, { useMemo, useState } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Progress } from "@/components/ui/progress";
import { Globe, Server, Shield, Activity, Play, Square, Search, Bug, FileWarning, Cpu } from "lucide-react";
import type { ScanConfig } from "@/types/models";

interface Props {
  busy: boolean;
  status?: string;
  progress?: number;
  warnings?: { level: string; message: string }[];
  onStart: (config: ScanConfig) => void;
  onStop?: () => void;
}

const MODULES = [
  { key: "recon", label: "Reconnaissance (DNS/subdomains/WHOIS)", icon: Search },
  { key: "ports", label: "Port scanning (nmap / connect engine)", icon: Server },
  { key: "cve", label: "CVE intelligence correlation", icon: Bug },
  { key: "web", label: "Quick web checks (SQLi/XSS/redirect/headers)", icon: Globe },
  { key: "web_vulnerability_scan", label: "Full web vulnerability suite (13 modules + XXE)", icon: Shield },
] as const;

const WEB_TESTS: { field: keyof ScanConfig; label: string }[] = [
  { field: "web_test_injection", label: "Injection (SQLi/Command/NoSQL/LDAP)" },
  { field: "web_test_xss", label: "XSS" },
  { field: "web_test_auth", label: "Authentication" },
  { field: "web_test_idor", label: "IDOR/access control" },
  { field: "web_test_csrf_ssrf", label: "CSRF/SSRF" },
  { field: "web_test_file_upload", label: "File upload/path traversal" },
  { field: "web_test_misconfiguration", label: "Misconfiguration/headers" },
  { field: "web_test_sensitive_data", label: "Sensitive data" },
  { field: "web_test_business_logic", label: "Business logic" },
  { field: "web_test_rate_limiting", label: "Rate limiting" },
  { field: "web_test_xxe", label: "XXE" },
];

const TargetSpecificationPanel: React.FC<Props> = ({
  busy, status = "idle", progress = 0, warnings = [], onStart, onStop,
}) => {
  const [target, setTarget] = useState("");
  const [classification, setClassification] = useState<"passive" | "active" | "hybrid">("active");
  const [modules, setModules] = useState<Record<string, boolean>>({
    recon: true, ports: true, cve: true, web: false, web_vulnerability_scan: true,
  });
  const [webTests, setWebTests] = useState<Record<string, boolean>>({
    web_test_injection: true, web_test_xss: true, web_test_auth: true, web_test_idor: true,
    web_test_csrf_ssrf: true, web_test_file_upload: true, web_test_misconfiguration: true,
    web_test_sensitive_data: true, web_test_business_logic: false, web_test_rate_limiting: false,
    web_test_xxe: true,
  });
  const [portRange, setPortRange] = useState("top-100");
  const [scanType, setScanType] = useState("connect");
  const [depth, setDepth] = useState<1 | 2 | 3>(2);
  const [scopeText, setScopeText] = useState("");
  const [projectName, setProjectName] = useState("");

  const scope = useMemo(
    () => scopeText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
    [scopeText],
  );

  const classificationPresets: Record<string, Partial<Record<string, boolean>>> = {
    passive: { recon: true, ports: false, cve: true, web: false, web_vulnerability_scan: false },
    active: { recon: true, ports: true, cve: true, web: false, web_vulnerability_scan: true },
    hybrid: { recon: true, ports: true, cve: true, web: true, web_vulnerability_scan: true },
  };

  const applyClassification = (value: "passive" | "active" | "hybrid") => {
    setClassification(value);
    setModules((m) => ({ ...m, ...classificationPresets[value] }));
  };

  const buildConfig = (): ScanConfig => ({
    target: target.trim(),
    scan_classification: classification,
    recon: !!modules.recon,
    ports: !!modules.ports,
    cve: !!modules.cve,
    web: !!modules.web,
    web_vulnerability_scan: !!modules.web_vulnerability_scan,
    web_depth: depth,
    port_range: portRange,
    scan_type: scanType,
    version_detect: classification !== "passive",
    recon_wordlist: "subdomains-top5000.txt",
    scope,
    project_name: projectName.trim() || undefined,
    ...Object.fromEntries(Object.entries(webTests).map(([k, v]) => [k, v])),
  });

  const canStart = target.trim().length > 0 && !busy;

  return (
    <Card className="border-border/70 bg-card/60 backdrop-blur-sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Activity className="h-4 w-4 text-primary" /> Target Specification
        </CardTitle>
        <CardDescription>
          Configure an authorized assessment. Active scanning of public targets is denied
          unless the target is authorized via scope or the backend allow-list.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="target">Target (domain, IP, or http(s) URL)</Label>
            <Input id="target" placeholder="127.0.0.1 · lab.internal · http://127.0.0.1:8000"
                   value={target} onChange={(e) => setTarget(e.target.value)} disabled={busy} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="project">Project name (optional)</Label>
            <Input id="project" placeholder="Q1 perimeter lab" value={projectName}
                   onChange={(e) => setProjectName(e.target.value)} disabled={busy} />
          </div>
          <div className="space-y-1.5">
            <Label>Scan classification</Label>
            <Select value={classification} onValueChange={(v) => applyClassification(v as typeof classification)} disabled={busy}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="passive">Passive — OSINT/DNS only</SelectItem>
                <SelectItem value="active">Active — intrusive modules</SelectItem>
                <SelectItem value="hybrid">Hybrid — all modules</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>Web test depth</Label>
            <Select value={String(depth)} onValueChange={(v) => setDepth(Number(v) as 1 | 2 | 3)} disabled={busy}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="1">1 — Basic</SelectItem>
                <SelectItem value="2">2 — Standard</SelectItem>
                <SelectItem value="3">3 — Deep</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>Port range preset</Label>
            <Select value={portRange} onValueChange={setPortRange} disabled={busy}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="top-100">Top 100</SelectItem>
                <SelectItem value="top-1000">Top 1000</SelectItem>
                <SelectItem value="top-5000">Top 5000</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>nmap scan type</Label>
            <Select value={scanType} onValueChange={setScanType} disabled={busy}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="connect">Connect (no root)</SelectItem>
                <SelectItem value="syn">SYN (root/Npcap)</SelectItem>
                <SelectItem value="aggressive">Aggressive (-A)</SelectItem>
                <SelectItem value="udp">UDP</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="space-y-2">
          <Label className="text-xs uppercase tracking-wide text-muted-foreground">Modules</Label>
          <div className="grid gap-2 md:grid-cols-2">
            {MODULES.map((m) => (
              <label key={m.key} className="flex items-center gap-2 rounded-md border border-border/60 p-2 text-xs">
                <input
                  type="checkbox"
                  className="h-4 w-4 accent-emerald-500"
                  checked={!!modules[m.key]}
                  disabled={busy}
                  onChange={(e) => setModules((s) => ({ ...s, [m.key]: e.target.checked }))}
                />
                <m.icon className="h-3.5 w-3.5 text-primary" />
                {m.label}
              </label>
            ))}
          </div>
        </div>

        {modules.web_vulnerability_scan && (
          <div className="space-y-2">
            <Label className="text-xs uppercase tracking-wide text-muted-foreground">Web suite tests</Label>
            <div className="grid gap-2 md:grid-cols-3">
              {WEB_TESTS.map((t) => (
                <label key={t.field} className="flex items-center gap-2 rounded-md border border-border/60 p-2 text-xs">
                  <input
                    type="checkbox"
                    className="h-4 w-4 accent-emerald-500"
                    checked={!!webTests[t.field]}
                    disabled={busy}
                    onChange={(e) => setWebTests((s) => ({ ...s, [t.field]: e.target.checked }))}
                  />
                  {t.label}
                </label>
              ))}
            </div>
          </div>
        )}

        <div className="space-y-1.5">
          <Label htmlFor="scope">Authorized scope (one entry per line — domains, IPs, CIDRs)</Label>
          <Textarea id="scope" rows={3} placeholder={"lab.internal\n192.168.1.0/24"}
                    value={scopeText} onChange={(e) => setScopeText(e.target.value)} disabled={busy} />
        </div>

        {warnings.length > 0 && (
          <div className="space-y-1 rounded-md border border-amber-500/30 bg-amber-500/10 p-2 text-xs text-amber-200">
            {warnings.map((w, i) => <p key={i}>{w.level === "error" ? "⛔" : "⚠️"} {w.message}</p>)}
          </div>
        )}

        {busy && (
          <div className="space-y-2">
            <Progress value={progress} className="h-2" />
            <p className="flex items-center gap-2 text-xs text-muted-foreground">
              <Cpu className="h-3.5 w-3.5 animate-pulse" /> {status || "Running"} — streaming live events from the backend.
            </p>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button onClick={() => onStart(buildConfig())} disabled={!canStart}>
            <Play className="mr-2 h-4 w-4" /> {busy ? "Scan in progress…" : "Start scan"}
          </Button>
          {busy && onStop && (
            <Button variant="destructive" onClick={onStop}>
              <Square className="mr-2 h-4 w-4" /> Stop
            </Button>
          )}
          {!busy && (
            <Badge variant="outline" className="self-center text-xs">
              <FileWarning className="mr-1 h-3 w-3" /> Results are scanner-generated only
            </Badge>
          )}
        </div>
      </CardContent>
    </Card>
  );
};

export default TargetSpecificationPanel;
