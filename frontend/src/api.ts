// Thin typed client for the WARDEN API.

export type Issue = { level: "error" | "warning"; field: string; message: string; origin: string };

export type ScopeData = {
  engagement: string;
  valid_from: string | null;
  valid_until: string | null;
  time_windows: string[];
  in_scope: { domains: string[]; ips: string[]; paths_excluded: string[] };
  out_of_scope: string[];
  allowed_tests: string[];
  forbidden_tests: string[];
  intensity: "safe" | "intrusive" | "destructive";
  rate_limit_rps: number;
  accounts: { role: string; id: string }[];
  contacts: Record<string, string>;
  data_retention_days: number | null;
  document_hash?: string;
  approved_by?: string;
  approved_at?: string;
};

export type ScopeVersion = {
  id: number;
  engagement_id: number;
  version: number;
  status: "extracting" | "draft" | "approved" | "failed" | "superseded";
  data: ScopeData;
  sources: Record<string, string[]>;
  issues: Issue[];
  model: string | null;
  error: string | null;
  approved_by: string | null;
  approved_at: string | null;
  document: { id: number; filename: string; sha256: string; text: string; hidden_text: string };
  created_at: string;
};

export type Engagement = {
  id: number;
  name: string;
  status: string;
  current_scope_id: number | null;
  created_at: string;
};

export type ScanRun = {
  id: number;
  kind: string;
  status: string;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
};

export type Asset = { id: number; kind: string; value: string; source: string; data: Record<string, unknown> };

export type Finding = {
  id: number;
  plugin: string;
  title: string;
  severity: string;
  status: string;
  url: string;
  description: string;
  remediation: string | null;
  wstg: string[];
};

export type WardenEvent = {
  id: number;
  type: string;
  level: "info" | "warning" | "error";
  message: string;
  created_at: string;
};

export type AuditEntry = {
  id: number;
  plugin: string;
  method: string;
  url: string;
  allowed: boolean;
  reason: string;
  created_at: string;
};

export type LLMCall = {
  id: number;
  purpose: string;
  model: string;
  status: "ok" | "error" | "cached" | "budget";
  duration_ms: number;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  chars_in: number;
  chars_out: number;
  prompt_hash: string;
  error: string | null;
  created_at: string;
};

export type LLMUsage = {
  summary: {
    budget: number;
    used: number;
    by_status: Record<string, number>;
    prompt_tokens: number;
    completion_tokens: number;
    total_ms: number;
  };
  calls: LLMCall[];
};

export const CATEGORIES = ["auth", "admin", "object_access", "user_data", "file", "search", "payment",
  "ai_feature", "graphql", "debug", "static", "other"] as const;

export type Classification = {
  categories: string[];
  source: "rules" | "llm" | "human" | "pending";
  confidence: number;
  reason: string;
};

export type AccessCell = {
  id: number;
  role: string;
  account: string | null;
  observed: "allowed" | "denied" | "not_found" | "redirect" | "error" | "unknown";
  status: number | null;
  expected: "allowed" | "denied" | null;
  expected_source: string | null;
};

export type EndpointParam = {
  id: number;
  name: string;
  location: string;
  type: string;
  required: boolean | null;
  examples: string[];
  data_object: string | null;
};

export type AppEndpoint = {
  id: number;
  method: string;
  host: string;
  path_template: string;
  operation: string | null;
  api_type: "rest" | "graphql" | "page";
  sources: string[];
  statuses: number[];
  content_types: string[];
  example_url: string;
  template_from_spec: boolean;
  auth_required: boolean | null;
  classification: Classification | null;
  hits: number;
  params: EndpointParam[];
  access: AccessCell[];
};

export type AppWorkflow = {
  id: number;
  name: string;
  source: string;
  role: string | null;
  account: string | null;
  steps: Record<string, unknown>[];
  data: Record<string, unknown>;
  updated_at: string;
};

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, init);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* not JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

const json = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export const api = {
  engagements: () => call<Engagement[]>("/engagements"),
  engagement: (id: number) => call<Engagement>(`/engagements/${id}`),
  createEngagement: (name: string) => call<Engagement>("/engagements", json("POST", { name })),
  uploadScope: (id: number, file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return call<ScopeVersion>(`/engagements/${id}/scope/document`, { method: "POST", body: fd });
  },
  versions: (id: number) => call<ScopeVersion[]>(`/engagements/${id}/scope/versions`),
  updateScope: (vid: number, data: ScopeData) => call<ScopeVersion>(`/scope/${vid}`, json("PUT", { data })),
  approveScope: (vid: number, approved_by: string) =>
    call<ScopeVersion>(`/scope/${vid}/approve`, json("POST", { approved_by })),
  startScan: (id: number) => call<ScanRun>(`/engagements/${id}/scans`, json("POST", { kind: "recon" })),
  stopScan: (rid: number) => call<ScanRun>(`/scans/${rid}/stop`, { method: "POST" }),
  scans: (id: number) => call<ScanRun[]>(`/engagements/${id}/scans`),
  assets: (id: number) => call<Asset[]>(`/engagements/${id}/assets`),
  findings: (id: number) => call<Finding[]>(`/engagements/${id}/findings`),
  audit: (id: number, blockedOnly = false) =>
    call<AuditEntry[]>(`/engagements/${id}/audit?blocked_only=${blockedOnly}`),
  llmCalls: (id: number) => call<LLMUsage>(`/engagements/${id}/llm-calls`),
  endpoints: (id: number) => call<AppEndpoint[]>(`/engagements/${id}/endpoints`),
  classifyEndpoints: (id: number) => call<{ status: string }>(`/engagements/${id}/endpoints/classify`, { method: "POST" }),
  setClassification: (epid: number, categories: string[], note = "") =>
    call<{ id: number; classification: Classification }>(`/endpoints/${epid}/classification`,
      json("PUT", { categories, note })),
  setExpected: (cid: number, expected: "allowed" | "denied" | null) =>
    call<AccessCell>(`/role-access/${cid}`, json("PUT", { expected })),
  workflows: (id: number) => call<AppWorkflow[]>(`/engagements/${id}/workflows`),
};

export function liveEvents(id: number, onEvent: (e: WardenEvent) => void): () => void {
  let closed = false;
  let last = 0;
  let ws: WebSocket | null = null;
  const connect = () => {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    ws = new WebSocket(`${proto}://${location.host}/api/ws/engagements/${id}?after=${last}`);
    ws.onmessage = (m) => {
      const ev = JSON.parse(m.data) as WardenEvent;
      last = Math.max(last, ev.id);
      onEvent(ev);
    };
    ws.onclose = () => {
      if (!closed) setTimeout(connect, 2000); // reconnect, resuming after the last event seen
    };
  };
  connect();
  return () => {
    closed = true;
    ws?.close();
  };
}
