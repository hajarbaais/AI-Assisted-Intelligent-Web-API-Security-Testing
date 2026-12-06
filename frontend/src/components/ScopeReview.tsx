import { ReactNode, useEffect, useState } from "react";
import { api, Issue, ScopeData, ScopeVersion } from "../api";

const CATEGORIES = [
  "recon", "web_vulns", "api_vulns", "access_control", "race", "llm_app",
  "dos", "social_engineering", "physical", "bruteforce",
];

const lines = (v: string) => v.split("\n").map((s) => s.trim()).filter(Boolean);

function FieldBox(p: { label: string; field: string; version: ScopeVersion; children: ReactNode }) {
  const issues: Issue[] = p.version.issues.filter((i) => i.field === p.field || i.field.startsWith(p.field + "."));
  const sources = p.version.sources[p.field] ?? [];
  return (
    <div className={`field ${issues.some((i) => i.level === "error") ? "has-error" : ""}`}>
      <label>{p.label}</label>
      <div className="field-body">
        {p.children}
        {sources.map((s, i) => (
          <div key={i} className="source">
            from the document: "{s}"
          </div>
        ))}
        {issues.map((i, k) => (
          <div key={k} className={`issue ${i.level}`}>
            {i.level === "error" ? "ERROR" : "WARNING"} ({i.origin}): {i.message}
          </div>
        ))}
      </div>
    </div>
  );
}

type Props = { version: ScopeVersion; onChange: (v: ScopeVersion) => void };

/** Phase 1, step 4: the operator checks every field against its source sentence, fixes, then approves. */
export default function ScopeReview({ version, onChange }: Props) {
  const [data, setData] = useState<ScopeData>(version.data);
  const [dirty, setDirty] = useState(false);
  const [approver, setApprover] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const readOnly = version.status !== "draft";

  useEffect(() => {
    setData(version.data);
    setDirty(false);
  }, [version]);

  const update = (patch: Partial<ScopeData>) => {
    setData((d) => ({ ...d, ...patch }));
    setDirty(true);
  };
  const updateInScope = (patch: Partial<ScopeData["in_scope"]>) => update({ in_scope: { ...data.in_scope, ...patch } });

  const errors = version.issues.filter((i) => i.level === "error");
  const docIssues = version.issues.filter((i) => i.field === "document" || i.field === "in_scope" || i.field === "scope");

  async function save() {
    setBusy(true);
    setError(null);
    try {
      onChange(await api.updateScope(version.id, data));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function approve() {
    setBusy(true);
    setError(null);
    try {
      onChange(await api.approveScope(version.id, approver));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const catBoxes = (p: { field: "allowed_tests" | "forbidden_tests" }) => (
    <div className="checks">
      {CATEGORIES.map((c) => (
        <label key={c} className="check">
          <input
            type="checkbox"
            disabled={readOnly}
            checked={data[p.field].includes(c)}
            onChange={(e) =>
              update({ [p.field]: e.target.checked ? [...data[p.field], c] : data[p.field].filter((x) => x !== c) })
            }
          />
          {c}
        </label>
      ))}
    </div>
  );

  return (
    <div className="review">
      <div className="review-head">
        <div>
          <strong>Scope v{version.version}</strong> <span className={`badge status-${version.status}`}>{version.status}</span>
          <span className="muted">
            {" "}
            - {version.document.filename} - extracted by {version.model ?? "?"} - sha256 {version.document.sha256.slice(0, 12)}...
          </span>
        </div>
        <div className="muted">
          {errors.length} error(s), {version.issues.length - errors.length} warning(s)
        </div>
      </div>

      {version.document.hidden_text && (
        <div className="alert">
          <strong>Hidden text found in the document</strong> (not visible to a human, NOT given to the AI). This is a
          typical prompt-injection technique. Approval is blocked: ask for a clean document.
          <pre>{version.document.hidden_text}</pre>
        </div>
      )}
      {docIssues.filter((i) => !version.document.hidden_text || !i.message.startsWith("hidden text")).map((i, k) => (
        <div key={k} className={`issue ${i.level}`}>
          {i.level.toUpperCase()} ({i.origin}) {i.field}: {i.message}
        </div>
      ))}

      <FieldBox version={version} label="Engagement" field="engagement">
        <input disabled={readOnly} value={data.engagement} onChange={(e) => update({ engagement: e.target.value })} />
      </FieldBox>
      <div className="two">
        <FieldBox version={version} label="Valid from" field="valid_from">
          <input
            type="datetime-local"
            disabled={readOnly}
            value={data.valid_from?.slice(0, 16) ?? ""}
            onChange={(e) => update({ valid_from: e.target.value || null })}
          />
        </FieldBox>
        <FieldBox version={version} label="Valid until" field="valid_until">
          <input
            type="datetime-local"
            disabled={readOnly}
            value={data.valid_until?.slice(0, 16) ?? ""}
            onChange={(e) => update({ valid_until: e.target.value || null })}
          />
        </FieldBox>
      </div>
      <FieldBox version={version} label="Allowed hours" field="time_windows">
        <textarea disabled={readOnly} rows={2} value={data.time_windows.join("\n")}
          onChange={(e) => update({ time_windows: lines(e.target.value) })} />
      </FieldBox>
      <div className="two">
        <FieldBox version={version} label="In scope - domains (one per line)" field="in_scope.domains">
          <textarea disabled={readOnly} rows={4} value={data.in_scope.domains.join("\n")}
            onChange={(e) => updateInScope({ domains: lines(e.target.value) })} />
        </FieldBox>
        <FieldBox version={version} label="In scope - IPs / CIDR" field="in_scope.ips">
          <textarea disabled={readOnly} rows={4} value={data.in_scope.ips.join("\n")}
            onChange={(e) => updateInScope({ ips: lines(e.target.value) })} />
        </FieldBox>
      </div>
      <div className="two">
        <FieldBox version={version} label="Excluded paths" field="in_scope.paths_excluded">
          <textarea disabled={readOnly} rows={3} value={data.in_scope.paths_excluded.join("\n")}
            onChange={(e) => updateInScope({ paths_excluded: lines(e.target.value) })} />
        </FieldBox>
        <FieldBox version={version} label="Out of scope" field="out_of_scope">
          <textarea disabled={readOnly} rows={3} value={data.out_of_scope.join("\n")}
            onChange={(e) => update({ out_of_scope: lines(e.target.value) })} />
        </FieldBox>
      </div>
      <FieldBox version={version} label="Allowed tests" field="allowed_tests">
        {catBoxes({ field: "allowed_tests" })}
      </FieldBox>
      <FieldBox version={version} label="Forbidden tests" field="forbidden_tests">
        {catBoxes({ field: "forbidden_tests" })}
      </FieldBox>
      <div className="three">
        <FieldBox version={version} label="Intensity" field="intensity">
          <select disabled={readOnly} value={data.intensity}
            onChange={(e) => update({ intensity: e.target.value as ScopeData["intensity"] })}>
            <option value="safe">safe</option>
            <option value="intrusive">intrusive</option>
            <option value="destructive">destructive (each action still needs approval)</option>
          </select>
        </FieldBox>
        <FieldBox version={version} label="Max requests / second" field="rate_limit_rps">
          <input type="number" min={0.1} step={0.5} disabled={readOnly} value={data.rate_limit_rps}
            onChange={(e) => update({ rate_limit_rps: Number(e.target.value) })} />
        </FieldBox>
        <FieldBox version={version} label="Evidence retention (days)" field="data_retention_days">
          <input type="number" min={1} disabled={readOnly} value={data.data_retention_days ?? ""}
            onChange={(e) => update({ data_retention_days: e.target.value ? Number(e.target.value) : null })} />
        </FieldBox>
      </div>
      <div className="two">
        <FieldBox version={version} label="Test accounts (role:id, one per line - no passwords)" field="accounts">
          <textarea disabled={readOnly} rows={3}
            value={data.accounts.map((a) => `${a.role}:${a.id}`).join("\n")}
            onChange={(e) =>
              update({
                accounts: lines(e.target.value).map((l) => {
                  const [role, ...rest] = l.split(":");
                  return { role: role.trim(), id: rest.join(":").trim() };
                }),
              })
            } />
        </FieldBox>
        <FieldBox version={version} label="Emergency contact" field="contacts.emergency">
          <input disabled={readOnly} value={data.contacts.emergency ?? ""}
            onChange={(e) => update({ contacts: { ...data.contacts, emergency: e.target.value } })} />
        </FieldBox>
      </div>

      {error && <p className="error">{error}</p>}

      {!readOnly && (
        <div className="actions">
          <button disabled={!dirty || busy} onClick={save}>
            Save changes and re-check
          </button>
          <span className="spacer" />
          <input placeholder="Approver name" value={approver} onChange={(e) => setApprover(e.target.value)} />
          <button className="primary" disabled={busy || dirty || !approver.trim() || errors.length > 0} onClick={approve}
            title={dirty ? "Save your changes first" : errors.length ? "Fix every error first" : ""}>
            Approve scope
          </button>
        </div>
      )}
      {version.status === "approved" && (
        <p className="ok">
          Approved by {version.approved_by} on {new Date(version.approved_at!).toLocaleString()} - read-only. Document
          hash {version.data.document_hash}. Every request WARDEN sends is checked against this version.
        </p>
      )}

      <details>
        <summary>Document text given to the AI</summary>
        <pre className="doc">{version.document.text}</pre>
      </details>
    </div>
  );
}
