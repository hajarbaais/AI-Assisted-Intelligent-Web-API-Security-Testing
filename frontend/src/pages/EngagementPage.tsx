import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import {
  api, AppEndpoint, AppWorkflow, Asset, AuditEntry, Engagement, Finding, LLMUsage, ScanRun, ScopeVersion, WardenEvent,
} from "../api";
import EndpointExplorer from "../components/EndpointExplorer";
import RoleMatrix from "../components/RoleMatrix";
import WorkflowViewer from "../components/WorkflowViewer";
import LiveLog from "../components/LiveLog";
import ScopeReview from "../components/ScopeReview";

type Tab = "scope" | "recon" | "endpoints" | "roles" | "workflows" | "audit" | "ai";

export default function EngagementPage() {
  const id = Number(useParams().id);
  const [eng, setEng] = useState<Engagement | null>(null);
  const [versions, setVersions] = useState<ScopeVersion[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [scans, setScans] = useState<ScanRun[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [ai, setAi] = useState<LLMUsage | null>(null);
  const [endpoints, setEndpoints] = useState<AppEndpoint[]>([]);
  const [workflows, setWorkflows] = useState<AppWorkflow[]>([]);
  const [tab, setTab] = useState<Tab>("scope");
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [e, v, sc, a, f, au, l, ep, wf] = await Promise.all([
        api.engagement(id), api.versions(id), api.scans(id), api.assets(id), api.findings(id), api.audit(id),
        api.llmCalls(id), api.endpoints(id), api.workflows(id),
      ]);
      setEng(e);
      setVersions(v);
      setScans(sc);
      setAssets(a);
      setFindings(f);
      setAudit(au);
      setAi(l);
      setEndpoints(ep);
      setWorkflows(wf);
      setSelected((cur) => cur ?? v[0]?.id ?? null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [id]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // refresh data when the live log reports something that changes it
  const onEvent = useCallback(
    (e: WardenEvent) => {
      if (/^(scope\.|scan\.|finding\.|model\.)/.test(e.type) || e.type === "plugin.started") refresh();
    },
    [refresh],
  );

  async function upload(file: File) {
    setUploading(true);
    setError(null);
    try {
      const v = await api.uploadScope(id, file);
      setSelected(v.id);
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setUploading(false);
    }
  }

  const version = versions.find((v) => v.id === selected) ?? null;
  const running = scans.find((s) => ["queued", "running", "stopping"].includes(s.status));
  const blocked = audit.filter((a) => !a.allowed);

  if (!eng) return <p>{error ?? "Loading..."}</p>;

  return (
    <>
      <h1>
        {eng.name} <span className={`badge status-${eng.status}`}>{eng.status}</span>
      </h1>
      {error && <p className="error">{error}</p>}

      <nav className="tabs">
        {(["scope", "recon", "endpoints", "roles", "workflows", "audit", "ai"] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
            {{
              scope: "1. Scope", recon: "2. Recon", endpoints: `3. Endpoints (${endpoints.length})`,
              roles: "Role matrix", workflows: `Workflows (${workflows.length})`,
              audit: `Audit (${blocked.length} blocked)`, ai: `AI calls (${ai?.summary.used ?? 0})`,
            }[t]}
          </button>
        ))}
      </nav>

      <div className="layout">
        <div className="main-col">
          {tab === "scope" && (
            <section className="card">
              <h2>Scope document</h2>
              <p className="muted">
                Upload the rules of engagement (PDF, DOCX or Markdown). The local AI extracts a draft scope, automatic
                checks flag problems, and you approve it. WARDEN only ever works from the approved version.
              </p>
              <input type="file" accept=".pdf,.docx,.md,.markdown,.txt" disabled={uploading}
                onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
              {uploading && <span className="muted"> uploading...</span>}

              {versions.length > 0 && (
                <div className="versions">
                  {versions.map((v) => (
                    <button key={v.id} className={v.id === selected ? "active" : ""} onClick={() => setSelected(v.id)}>
                      v{v.version} - {v.status}
                    </button>
                  ))}
                </div>
              )}
              {version?.status === "extracting" && (
                <p className="muted">The AI is reading the document... (a local 7B model can take a minute)</p>
              )}
              {version?.status === "failed" && <p className="error">Extraction failed: {version.error}</p>}
              {version && ["draft", "approved", "superseded"].includes(version.status) && (
                <ScopeReview version={version} onChange={() => refresh()} />
              )}
            </section>
          )}

          {tab === "recon" && (
            <section className="card">
              <h2>Reconnaissance</h2>
              {!eng.current_scope_id && <p className="error">Approve a scope first.</p>}
              <div className="row">
                <button className="primary" disabled={!eng.current_scope_id || !!running}
                  onClick={() => api.startScan(id).then(refresh).catch((e) => setError(e.message))}>
                  Start recon
                </button>
                {running && (
                  <button className="danger" onClick={() => api.stopScan(running.id).then(refresh)}>
                    Stop (kill switch)
                  </button>
                )}
              </div>
              <h3>Scans</h3>
              <table>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td>#{s.id}</td>
                      <td>{s.kind}</td>
                      <td><span className={`badge status-${s.status}`}>{s.status}</span></td>
                      <td>{s.started_at && new Date(s.started_at).toLocaleString()}</td>
                      <td className="error">{s.error}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <h3>Assets ({assets.length})</h3>
              <table>
                <thead><tr><th>Kind</th><th>Value</th><th>Source</th><th>Details</th></tr></thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id}>
                      <td>{a.kind}</td>
                      <td className="mono">{a.value}</td>
                      <td>{a.source}</td>
                      <td className="mono small">{JSON.stringify(a.data)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <h3>Findings ({findings.length})</h3>
              <table>
                <thead><tr><th>Severity</th><th>Title</th><th>URL</th><th>WSTG</th></tr></thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                      <td title={f.description}>{f.title}</td>
                      <td className="mono">{f.url}</td>
                      <td>{f.wstg.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {tab === "endpoints" && <EndpointExplorer engagementId={id} endpoints={endpoints} onChange={refresh} />}
          {tab === "roles" && <RoleMatrix endpoints={endpoints} onChange={refresh} />}
          {tab === "workflows" && <WorkflowViewer workflows={workflows} />}

          {tab === "audit" && (
            <section className="card">
              <h2>Request audit</h2>
              <p className="muted">Every request WARDEN tried to send, and the scope decision. Blocked requests never left.</p>
              <table>
                <thead><tr><th>Time</th><th>Decision</th><th>Plugin</th><th>Request</th><th>Reason</th></tr></thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id} className={a.allowed ? "" : "blocked"}>
                      <td>{new Date(a.created_at).toLocaleTimeString()}</td>
                      <td>{a.allowed ? "allowed" : "BLOCKED"}</td>
                      <td>{a.plugin}</td>
                      <td className="mono">{a.method} {a.url}</td>
                      <td>{a.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {tab === "ai" && ai && (
            <section className="card">
              <h2>AI calls</h2>
              <p className="muted">
                Every call to the local model. Prompts are not stored, only their hash. Cached answers do not
                count against the budget.
              </p>
              <p>
                Budget: <strong>{ai.summary.used} / {ai.summary.budget}</strong> calls
                {" - "}tokens in {ai.summary.prompt_tokens}, out {ai.summary.completion_tokens}
                {" - "}total {(ai.summary.total_ms / 1000).toFixed(1)} s
                {" - "}{Object.entries(ai.summary.by_status).map(([k, n]) => `${k}: ${n}`).join(", ")}
              </p>
              <table>
                <thead>
                  <tr><th>Time</th><th>Purpose</th><th>Model</th><th>Status</th><th>Duration</th><th>Tokens</th><th>Hash</th></tr>
                </thead>
                <tbody>
                  {ai.calls.map((c) => (
                    <tr key={c.id} className={c.status === "error" || c.status === "budget" ? "blocked" : ""}>
                      <td>{new Date(c.created_at).toLocaleTimeString()}</td>
                      <td>{c.purpose}</td>
                      <td className="mono">{c.model}</td>
                      <td title={c.error ?? ""}>{c.status}</td>
                      <td>{(c.duration_ms / 1000).toFixed(1)} s</td>
                      <td>{c.prompt_tokens ?? "-"} / {c.completion_tokens ?? "-"}</td>
                      <td className="mono">{c.prompt_hash}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </div>
        <aside className="side-col">
          <h2>Live log</h2>
          <LiveLog engagementId={id} onEvent={onEvent} />
        </aside>
      </div>
    </>
  );
}
