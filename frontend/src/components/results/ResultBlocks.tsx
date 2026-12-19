import React from "react";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { SeverityBadge, StatusBadge, cvssLabel, EmptyBlock } from "@/components/common/StateBlocks";
import type {
  AiAnalysisPayload, CveResultsPayload, PortResult, ReconResult,
  ScanResults, StandardFinding, TechResult, WebResultsPayload,
} from "@/types/models";

const SectionCard: React.FC<{
  title: string; description?: string; children: React.ReactNode; right?: React.ReactNode;
}> = ({ title, description, children, right }) => (
  <Card className="border-border/70 bg-card/60 backdrop-blur-sm">
    <CardHeader className="flex flex-row items-start justify-between space-y-0">
      <div>
        <CardTitle className="text-base">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </div>
      {right}
    </CardHeader>
    <CardContent className="space-y-3 text-sm">{children}</CardContent>
  </Card>
);

export const ReconBlock: React.FC<{ recon?: ReconResult }> = ({ recon }) => {
  if (!recon) return <EmptyBlock title="No reconnaissance data" hint="Enable the recon module to collect subdomain, DNS, and WHOIS results." />;
  const whois = recon.whois;
  return (
    <SectionCard title="Reconnaissance" description={`Domain ${recon.domain} — ${recon.total} live subdomain(s), ${recon.passive_found} passive candidate(s)`}>
      <div className="text-xs text-muted-foreground">
        Root DNS — A: {recon.root?.a?.join(", ") || "—"} · NS: {recon.root?.ns?.join(", ") || "—"} · MX: {recon.root?.mx?.filter(Boolean).join(", ") || "—"}
      </div>
      <Table>
        <TableHeader><TableRow><TableHead>Subdomain</TableHead><TableHead>IPv4</TableHead><TableHead>CNAME</TableHead><TableHead>CDN</TableHead><TableHead>Source</TableHead></TableRow></TableHeader>
        <TableBody>
          {recon.subdomains.slice(0, 25).map((s) => (
            <TableRow key={s.subdomain}>
              <TableCell className="font-medium">{s.subdomain}</TableCell>
              <TableCell>{s.ipv4?.join(", ") || "—"}</TableCell>
              <TableCell className="max-w-48 truncate">{s.cname?.join(" → ") || "—"}</TableCell>
              <TableCell>{s.cdn || "—"}</TableCell>
              <TableCell>{s.source}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {whois && (
        <div className="rounded-md border border-border/60 bg-muted/20 p-3 text-xs">
          <p className="mb-1 font-medium">WHOIS / RDAP</p>
          {whois.error
            ? <p className="text-muted-foreground">{whois.error}</p>
            : (
              <ul className="space-y-1">
                <li>Registrar: {whois.registrar || "—"}</li>
                <li>Registered: {whois.events?.registration || "—"}</li>
                <li>Expires: {whois.events?.expiration || "—"}</li>
                <li>Nameservers: {whois.nameservers?.join(", ") || "—"}</li>
              </ul>
            )}
        </div>
      )}
    </SectionCard>
  );
};

export const PortsBlock: React.FC<{ ports?: PortResult }> = ({ ports }) => {
  if (!ports) return <EmptyBlock title="No port scan data" hint="Enable the port scanning module (nmap, or the built-in connect engine when nmap is absent)." />;
  return (
    <SectionCard
      title="Port Scan"
      description={`${ports.target} — ${ports.open_ports?.length ?? 0} open port(s)${ports.engine === "python-connect-fallback" ? " (built-in connect engine; nmap unavailable)" : ports.engine ? ` (${ports.engine})` : ""}`}
    >
      {ports.error && <p className="text-xs text-destructive">{ports.error}</p>}
      <Table>
        <TableHeader><TableRow><TableHead>Port</TableHead><TableHead>Proto</TableHead><TableHead>Service</TableHead><TableHead>Product</TableHead><TableHead>Version</TableHead><TableHead>Extra</TableHead></TableRow></TableHeader>
        <TableBody>
          {ports.open_ports.map((p, i) => (
            <TableRow key={`${p.port}-${i}`}>
              <TableCell className="font-medium">{p.port}</TableCell>
              <TableCell>{p.proto}</TableCell>
              <TableCell>{p.service}</TableCell>
              <TableCell>{p.product || "—"}</TableCell>
              <TableCell>{p.version || "—"}</TableCell>
              <TableCell className="max-w-64 truncate text-xs text-muted-foreground">{p.extrainfo || Object.values(p.scripts || {})[0] || "—"}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <p className="text-xs text-muted-foreground">Scan args: {ports.scan_args || "—"}</p>
    </SectionCard>
  );
};

export const TechBlock: React.FC<{ tech?: TechResult }> = ({ tech }) => {
  if (!tech) return <EmptyBlock title="No technology fingerprint" hint="The fingerprint module performs one real HTTP request against the target." />;
  return (
    <SectionCard title="Technology Fingerprint" description={`${tech.url} — HTTP ${tech.http_status ?? "n/a"}`}>
      {tech.technologies.length === 0
        ? <p className="text-xs text-muted-foreground">No technologies identified from the response.</p>
        : tech.technologies.map((t) => (
          <div key={t.name} className="flex items-start justify-between gap-3 rounded-md border border-border/60 p-2">
            <div>
              <p className="font-medium">{t.name}</p>
              <p className="text-xs text-muted-foreground break-all">{t.evidence}</p>
            </div>
            <Badge variant="outline">{t.confidence}</Badge>
          </div>
        ))}
    </SectionCard>
  );
};

export const CveBlock: React.FC<{ cve?: CveResultsPayload }> = ({ cve }) => {
  if (!cve) return <EmptyBlock title="No CVE intelligence" hint="Enable CVE correlation to attach advisory records with provenance-labelled CVSS." />;
  const linkage = cve.finding_linkage;
  return (
    <SectionCard title="CVE Intelligence" description={`${cve.total_cves} record(s) from ${cve.sources_used.join(", ") || "advisory providers"}${cve.searchsploit_available ? " + ExploitDB" : ""}`}>
      <p className="text-xs text-muted-foreground">
        Severity split: {Object.entries(cve.summary?.by_severity || {}).map(([k, v]) => `${k}:${v}`).join(" · ") || "—"}
        {linkage ? ` — linked to ${linkage.linked_findings} finding(s); every link requires applicability verification` : ""}
      </p>
      <Table>
        <TableHeader><TableRow><TableHead>CVE</TableHead><TableHead>Severity</TableHead><TableHead>CVSS (source)</TableHead><TableHead>CWE</TableHead><TableHead>Basis</TableHead><TableHead>References</TableHead></TableRow></TableHeader>
        <TableBody>
          {cve.records.slice(0, 30).map((r) => (
            <TableRow key={r.cve_id}>
              <TableCell className="font-medium">{r.cve_id}</TableCell>
              <TableCell><SeverityBadge severity={r.severity} /></TableCell>
              <TableCell className="text-xs">{cvssLabel(r.cvss)}</TableCell>
              <TableCell>{r.cwe_id || "—"}</TableCell>
              <TableCell className="max-w-56 truncate text-xs text-muted-foreground">{r.affected?.basis}</TableCell>
              <TableCell className="max-w-48 truncate text-xs">
                <a className="text-sky-400 hover:underline" href={r.references[0]} target="_blank" rel="noreferrer">{r.references[0]}</a>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </SectionCard>
  );
};

export const FindingsBlock: React.FC<{ payload?: WebResultsPayload; onSelect?: (f: StandardFinding) => void }> = ({ payload, onSelect }) => {
  if (!payload) return <EmptyBlock title="No web vulnerability data" hint="Enable the web vulnerability modules to populate standardized findings." />;
  const confirmed = payload.summary?.by_status?.confirmed ?? 0;
  const suspected = payload.summary?.by_status?.suspected ?? 0;
  return (
    <SectionCard
      title="Web Vulnerability Findings"
      description={`${payload.engine} engine — ${payload.total_findings} finding(s) (${confirmed} confirmed / ${suspected} suspected)`}
    >
      {payload.findings.length === 0
        ? <p className="text-xs text-muted-foreground">The scan completed with zero web findings recorded.</p>
        : payload.findings.map((f) => (
          <button
            key={f.finding_id}
            onClick={() => onSelect?.(f)}
            className="w-full rounded-md border border-border/60 p-3 text-left transition hover:border-primary/50 hover:bg-primary/5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={f.severity} />
                <StatusBadge status={f.status} />
                <span className="font-medium">{f.name}</span>
                <Badge variant="outline" className="text-xs">{f.cwe_id || "no CWE"}</Badge>
              </div>
              <span className="text-xs text-muted-foreground">
                conf {f.confidence?.score ?? "—"} · cvss {cvssLabel(f.cvss)}
                {f.cve_ids?.length ? ` · CVEs: ${f.cve_ids.join(", ")}` : ""}
              </span>
            </div>
            <p className="mt-1 text-xs text-muted-foreground break-all">{f.endpoint || "—"}{f.parameter ? ` · param: ${f.parameter}` : ""}</p>
            <p className="mt-1 line-clamp-2 text-xs">{f.evidence || f.description}</p>
          </button>
        ))}
    </SectionCard>
  );
};

export const AiBlock: React.FC<{ ai?: AiAnalysisPayload }> = ({ ai }) => {
  if (!ai) return <EmptyBlock title="No AI analysis" hint="AI-assisted analysis runs after scanning modules complete." />;
  return (
    <SectionCard title="AI-Assisted Analysis" description={ai.generated_by}>
      <p className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2 text-xs text-amber-200">{ai.disclaimer}</p>
      <pre className="whitespace-pre-wrap rounded-md border border-border/60 bg-muted/20 p-3 text-xs">{ai.executive_summary}</pre>
      {ai.prioritized_findings.slice(0, 6).map((p) => (
        <div key={p.finding_id || p.rank} className="rounded-md border border-border/60 p-2 text-xs">
          <p className="font-medium">#{p.rank} {p.name} — {p.severity} / {p.status} (priority {p.priority_score})</p>
          <p className="mt-1 text-muted-foreground">{p.explanation}</p>
          <p className="mt-1 text-emerald-300">Remediation: {p.remediation_summary}</p>
        </div>
      ))}
      {ai.remote && !ai.remote.used && <p className="text-xs text-muted-foreground">Remote AI: {ai.remote.note}</p>}
    </SectionCard>
  );
};

export const HistoryBlock: React.FC<{
  scans: { scan_id: string; scan_type?: string; timestamp: string }[] | undefined;
  selected: number;
  onSelect: (index: number) => void;
}> = ({ scans, selected, onSelect }) => {
  if (!scans?.length) return <EmptyBlock title="No scan history" hint="Run a scan against this target to build history." />;
  return (
    <SectionCard title="Scan History" description={`${scans.length} recorded scan(s)`}>
      <div className="flex flex-wrap gap-2">
        {scans.map((s, i) => (
          <button
            key={s.scan_id}
            onClick={() => onSelect(i)}
            className={`rounded-md border px-3 py-1.5 text-xs transition ${i === selected ? "border-primary bg-primary/10 text-primary" : "border-border/60 text-muted-foreground hover:border-primary/40"}`}
          >
            #{i + 1} · {s.scan_type || "scan"} · {new Date(s.timestamp).toLocaleString()}
          </button>
        ))}
      </div>
    </SectionCard>
  );
};

export const ResultSections: React.FC<{
  results: ScanResults;
  onSelectFinding?: (f: StandardFinding) => void;
}> = ({ results, onSelectFinding }) => (
  <div className="space-y-6">
    <ReconBlock recon={results.recon} />
    <PortsBlock ports={results.ports} />
    <TechBlock tech={results.tech} />
    <FindingsBlock payload={results.web_vulnerabilities} onSelect={onSelectFinding} />
    <FindingsBlock payload={results.web} onSelect={onSelectFinding} />
    <CveBlock cve={results.cve} />
    <AiBlock ai={results.ai_analysis} />
  </div>
);
