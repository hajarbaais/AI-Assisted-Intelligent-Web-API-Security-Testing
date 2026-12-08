import { api, AccessCell, AppEndpoint } from "../api";

type Props = { endpoints: AppEndpoint[]; onChange: () => void };

const NEXT: Record<string, "allowed" | "denied" | null> = { none: "allowed", allowed: "denied", denied: null };

function who(c: { role: string; account: string | null }) {
  return c.account ? `${c.account} (${c.role})` : c.role;
}

function Cell({ cell, onChange }: { cell: AccessCell | undefined; onChange: () => void }) {
  if (!cell) return <td className="muted">-</td>;
  const suspicious = cell.observed === "allowed" && cell.expected === "denied";
  const next = NEXT[cell.expected ?? "none"];
  return (
    <td className={suspicious ? "blocked" : ""}
      title={`observed ${cell.observed}${cell.status ? ` (HTTP ${cell.status})` : ""}; expected ${cell.expected ?? "not set"}`}>
      <strong>{cell.observed}</strong>{cell.status ? ` ${cell.status}` : ""}
      <div className="small">
        expected:{" "}
        <button className="small" onClick={() => api.setExpected(cell.id, next).then(onChange)}>
          {cell.expected ?? "?"}
        </button>
      </div>
    </td>
  );
}

export default function RoleMatrix({ endpoints, onChange }: Props) {
  const rows = endpoints.filter((e) => e.access.length > 0);
  const columns = Array.from(new Map(rows.flatMap((e) => e.access).map((c) => [who(c), c])).values())
    .sort((a, b) => (a.role === "anonymous" ? -1 : b.role === "anonymous" ? 1 : who(a).localeCompare(who(b))));
  const suspicious = rows.flatMap((e) => e.access).filter((c) => c.observed === "allowed" && c.expected === "denied");

  return (
    <section className="card">
      <h2>Role matrix</h2>
      <p className="muted">
        Observed access per session (from the discovery plugins) and the expected access (set by you, click to cycle
        ? / allowed / denied). A cell allowed but expected denied is a candidate for the access control tests
        (BOLA / BFLA, Sprint 4).
      </p>
      <p>{suspicious.length} suspicious cell(s).</p>
      {rows.length === 0 ? <p className="muted">No observation with a session yet. Run recon with test accounts.</p> : (
        <table>
          <thead>
            <tr><th>Endpoint</th>{columns.map((c) => <th key={who(c)}>{who(c)}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id}>
                <td className="mono">{e.method} {e.path_template}</td>
                {columns.map((col) => (
                  <Cell key={who(col)} onChange={onChange}
                    cell={e.access.find((c) => c.role === col.role && c.account === col.account)} />
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
