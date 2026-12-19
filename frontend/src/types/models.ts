// Shared frontend models mirroring the backend's standardized payloads.

export type Severity = "Critical" | "High" | "Medium" | "Low" | "N/A" | "Info";

export interface CvssBlock {
  score: number | null;
  vector?: string | null;
  source: string; // "none" | "estimated-from-severity" | "provider:*" | "cve-correlated"
}

export interface StandardFinding {
  finding_id: string;
  name: string;
  severity: Severity;
  status: "confirmed" | "suspected";
  description: string;
  endpoint: string;
  url?: string;
  method?: string;
  parameter: string;
  payload?: string;
  evidence: string;
  cwe_id: string;
  cve_ids: string[];
  cvss: CvssBlock;
  owasp_category: string;
  remediation: string[];
  confidence: { score: number; level: string; false_positive_risk?: number };
  module?: string;
  verification_steps?: string[];
  cve_linkage?: { cve_id: string; reason: string }[];
}

export interface CveRecord {
  cve_id: string;
  severity: Severity;
  cvss: CvssBlock;
  cwe_id: string;
  description: string;
  references: string[];
  remediation: string[];
  sources: string[];
  exploits: string[];
  affected: { basis: string; keyword: string };
  evidence: string;
}

export interface ReconResult {
  domain: string;
  subdomains: { subdomain: string; ipv4: string[]; cname: string[]; cdn: string | null; source: string }[];
  root: { a: string[]; ns: string[]; mx: string[] };
  passive_found: number;
  total: number;
  whois?: {
    registrar?: string | null;
    events?: Record<string, string>;
    nameservers?: string[];
    status?: string[];
    error?: string;
  };
}

export interface PortResult {
  target: string;
  engine?: string;
  scan_args?: string;
  host_info?: { ip?: string; hostname?: string };
  os_info?: Record<string, unknown> | {};
  open_ports: {
    port: number; proto: string; state: string; service: string;
    product?: string; version?: string; extrainfo?: string; scripts?: Record<string, string>;
  }[];
  error?: string;
}

export interface TechResult {
  url: string;
  reachable: boolean;
  http_status?: number;
  technologies: { name: string; evidence: string; confidence: string }[];
  error?: string;
}

export interface WebResultsPayload {
  engine: string;
  target?: string;
  findings: StandardFinding[];
  total?: number;
  total_findings: number;
  high_severity_count: number;
  summary: {
    by_severity?: Partial<Record<Severity, number>>;
    by_status: { confirmed: number; suspected: number };
    by_type?: Record<string, number>;
  };
}

export interface CveResultsPayload {
  records: CveRecord[];
  total_cves: number;
  sources_used: string[];
  searchsploit_available: boolean;
  summary: { by_severity: Record<string, number>; by_source: Record<string, number> };
  finding_linkage?: { linked_findings: number; links: number; policy: string };
}

export interface AiAnalysisPayload {
  generated_by: string;
  model_claim: string;
  disclaimer: string;
  executive_summary: string;
  prioritized_findings: {
    rank: number; finding_id: string; name: string; severity: Severity;
    status: string; priority_score: number; explanation: string;
    remediation_summary: string;
  }[];
  cve_explanations: { cve_id: string; explanation: string }[];
  report_outline: Record<string, string[]>;
  remote: { used: boolean; note?: string };
}

export interface ScanConfig {
  target: string;
  scan_classification: "passive" | "active" | "hybrid";
  recon: boolean;
  ports: boolean;
  cve: boolean;
  web: boolean;
  web_vulnerability_scan: boolean;
  web_depth: 1 | 2 | 3;
  port_range: string;
  scan_type: string;
  version_detect: boolean;
  recon_wordlist: string;
  scope: string[];
  project_name?: string;
  web_test_injection?: boolean;
  web_test_xss?: boolean;
  web_test_auth?: boolean;
  web_test_idor?: boolean;
  web_test_csrf_ssrf?: boolean;
  web_test_file_upload?: boolean;
  web_test_misconfiguration?: boolean;
  web_test_sensitive_data?: boolean;
  web_test_business_logic?: boolean;
  web_test_rate_limiting?: boolean;
  web_test_xxe?: boolean;
}

export interface ScanStatus {
  scan_id: string;
  status: "running" | "done" | "error" | "stopped";
  target: string;
  events_count: number;
  project_id?: string | null;
  project_name?: string | null;
}

export interface ScanEvent {
  event: string;
  [key: string]: unknown;
}

export interface ProjectSummaryRow {
  id: string;
  name: string;
  target: string;
  status: string;
  scan_count: number;
  created_at?: string;
  updated_at?: string;
  modules?: Record<string, boolean>;
  summary?: Record<string, number | string>;
}

export interface ProjectDetail {
  id: string;
  name: string;
  target: string;
  status: string;
  config: Record<string, unknown>;
  results: ScanResults;
  created_at?: string;
  updated_at?: string;
  scan_count: number;
  scans: { scan_id: string; scan_type?: string; timestamp: string; config?: Record<string, unknown>; results?: ScanResults }[];
}

export interface ScanResults {
  recon?: ReconResult;
  ports?: PortResult;
  tech?: TechResult;
  web?: WebResultsPayload;
  web_vulnerabilities?: WebResultsPayload;
  cve?: CveResultsPayload;
  ai_analysis?: AiAnalysisPayload;
  [key: string]: unknown;
}

export interface DashboardStats {
  totals: { projects: number; ports: number; cves: number; subdomains: number; web: number };
  severity: Record<string, number>;
  module_usage: Record<string, number>;
  active_scans?: number;
  recent_projects?: ProjectSummaryRow[];
}
