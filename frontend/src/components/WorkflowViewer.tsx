import { AppWorkflow } from "../api";

type Step = {
  index?: number;
  method?: string;
  path_template?: string;
  kind?: string;
  status?: number | null;
  state_before?: string;
  state_after?: string;
  depends_on?: number[];
  consumes?: { from_step: number; from: string; to: string; kind: string }[];
  note?: string;
};

export default function WorkflowViewer({ workflows }: { workflows: AppWorkflow[] }) {
  if (workflows.length === 0) {
    return (
      <section className="card">
        <h2>Workflows</h2>
        <p className="muted">No workflow recorded yet (recon.workflows plugin or a HAR import).</p>
      </section>
    );
  }
  return (
    <section className="card">
      <h2>Workflows ({workflows.length})</h2>
      <p className="muted">
        Multi-step flows as state machines: each write moves the flow to the next state; "uses" shows which value a
        step takes from an earlier response. Secrets are masked.
      </p>
      {workflows.map((w) => (
        <details key={w.id} open={workflows.length === 1}>
          <summary>
            <strong>{w.name}</strong> - {w.account ?? w.role ?? "no session"} - {w.steps.length} steps - {w.source}
          </summary>
          <table>
            <thead><tr><th>#</th><th>Request</th><th>Kind</th><th>HTTP</th><th>State</th><th>Uses</th><th>Note</th></tr></thead>
            <tbody>
              {(w.steps as Step[]).map((st, i) => (
                <tr key={i}>
                  <td>{st.index ?? i + 1}</td>
                  <td className="mono">{st.method} {st.path_template}</td>
                  <td>{st.kind ?? "-"}</td>
                  <td>{st.status ?? "-"}</td>
                  <td>{st.state_before && st.state_after && st.state_before !== st.state_after
                    ? `${st.state_before} -> ${st.state_after}` : st.state_after ?? "-"}</td>
                  <td className="small">
                    {(st.consumes ?? []).map((c) => `step ${c.from_step}: ${c.from} -> ${c.to}`).join("; ") || "-"}
                  </td>
                  <td>{st.note ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ))}
    </section>
  );
}
