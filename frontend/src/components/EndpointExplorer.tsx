import { Fragment, useMemo, useState } from "react";
import { api, AppEndpoint, CATEGORIES } from "../api";

type Props = { engagementId: number; endpoints: AppEndpoint[]; onChange: () => void };

function label(e: AppEndpoint) {
  return e.operation ? `${e.method} ${e.path_template} (${e.operation})` : `${e.method} ${e.path_template}`;
}

function CategoryEditor({ ep, onDone }: { ep: AppEndpoint; onDone: () => void }) {
  const [cats, setCats] = useState<string[]>(ep.classification?.categories ?? []);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const toggle = (c: string) => setCats((cur) => (cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]));
  return (
    <div className="card">
      <div className="checks">
        {CATEGORIES.map((c) => (
          <label key={c} className="check">
            <input type="checkbox" checked={cats.includes(c)} onChange={() => toggle(c)} /> {c}
          </label>
        ))}
      </div>
      <div className="row">
        <input placeholder="Note (why)" value={note} onChange={(e) => setNote(e.target.value)} />
        <button className="primary" disabled={cats.length === 0}
          onClick={() => api.setClassification(ep.id, cats, note).then(onDone).catch((e) => setErr(e.message))}>
          Save (human)
        </button>
      </div>
      {err && <p className="error">{err}</p>}
    </div>
  );
}

export default function EndpointExplorer({ engagementId, endpoints, onChange }: Props) {
  const [filter, setFilter] = useState("");
  const [category, setCategory] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [editing, setEditing] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const shown = useMemo(() => {
    const f = filter.toLowerCase();
    return endpoints.filter((e) =>
      (!f || label(e).toLowerCase().includes(f) || e.host.toLowerCase().includes(f)) &&
      (!category || (category === "unclassified" ? !e.classification || e.classification.source === "pending"
        : e.classification?.categories.includes(category))));
  }, [endpoints, filter, category]);

  const undecided = endpoints.filter((e) => !e.classification || e.classification.source === "pending").length;

  async function classify() {
    setBusy(true);
    setError(null);
    try {
      await api.classifyEndpoints(engagementId);
      onChange();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h2>Endpoints ({endpoints.length})</h2>
      <p className="muted">
        Every endpoint found by the discovery plugins, grouped by template. Categories come from rules (free), the
        local AI (only for what rules did not decide) or a human (never overwritten).
      </p>
      <div className="row">
        <input placeholder="Filter (path, host, method)" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <select value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">all categories</option>
          <option value="unclassified">unclassified ({undecided})</option>
          {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <button className="primary" disabled={busy || undecided === 0} onClick={classify}
          title="Start Ollama first; stop the Docker lab if RAM is short">
          {busy ? "Classifying..." : `Classify ${undecided} with AI`}
        </button>
      </div>
      {error && <p className="error">{error}</p>}
      <table>
        <thead>
          <tr><th>Endpoint</th><th>Type</th><th>Categories</th><th>By</th><th>Seen</th><th>Sources</th><th></th></tr>
        </thead>
        <tbody>
          {shown.map((e) => (
            <Fragment key={e.id}>
              <tr>
                <td className="mono">
                  <button className="small" onClick={() => setOpen(open === e.id ? null : e.id)}>
                    {open === e.id ? "-" : "+"}
                  </button>{" "}
                  {label(e)}
                  <div className="muted small">{e.host}{e.template_from_spec ? " - template from spec" : ""}</div>
                </td>
                <td>{e.api_type}</td>
                <td>{(e.classification?.categories ?? []).map((c) => <span key={c} className="badge">{c}</span>)}</td>
                <td title={e.classification?.reason ?? ""}>
                  {e.classification ? `${e.classification.source} ${e.classification.source === "llm"
                    ? Math.round(e.classification.confidence * 100) + "%" : ""}` : "-"}
                </td>
                <td>{e.statuses.join(", ") || "-"}</td>
                <td>{e.sources.join(", ")}</td>
                <td><button onClick={() => setEditing(editing === e.id ? null : e.id)}>Edit</button></td>
              </tr>
              {editing === e.id && (
                <tr>
                  <td colSpan={7}>
                    <CategoryEditor ep={e} onDone={() => { setEditing(null); onChange(); }} />
                  </td>
                </tr>
              )}
              {open === e.id && (
                <tr>
                  <td colSpan={7}>
                    <div className="mono small">{e.example_url}</div>
                    {e.params.length === 0 ? <p className="muted">No parameters seen.</p> : (
                      <table>
                        <thead><tr><th>Parameter</th><th>In</th><th>Type</th><th>Required</th><th>Examples (masked)</th></tr></thead>
                        <tbody>
                          {e.params.map((p) => (
                            <tr key={p.id}>
                              <td className="mono">{p.name}</td><td>{p.location}</td><td>{p.type}</td>
                              <td>{p.required === null ? "?" : p.required ? "yes" : "no"}</td>
                              <td className="mono">{p.examples.join(" | ")}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </section>
  );
}
