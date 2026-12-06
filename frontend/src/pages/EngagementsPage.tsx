import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, Engagement } from "../api";

export default function EngagementsPage() {
  const [items, setItems] = useState<Engagement[]>([]);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    api.engagements().then(setItems).catch((e) => setError(e.message));
  }, []);

  async function create(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    try {
      const eng = await api.createEngagement(name.trim());
      navigate(`/engagements/${eng.id}`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <>
      <h1>Engagements</h1>
      <section className="card">
        <h2>New engagement</h2>
        <p className="muted">
          Step 1 of the wizard: name the engagement. Next you upload the scope document (rules of engagement).
        </p>
        <form onSubmit={create} className="row">
          <input placeholder="e.g. ShopAI lab - March 2027" value={name} onChange={(e) => setName(e.target.value)} />
          <button type="submit">Create</button>
        </form>
      </section>
      {error && <p className="error">{error}</p>}
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Name</th>
            <th>Status</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.id}>
              <td>{e.id}</td>
              <td>
                <Link to={`/engagements/${e.id}`}>{e.name}</Link>
              </td>
              <td>
                <span className={`badge status-${e.status}`}>{e.status}</span>
              </td>
              <td>{new Date(e.created_at).toLocaleString()}</td>
            </tr>
          ))}
          {items.length === 0 && (
            <tr>
              <td colSpan={4} className="muted">
                No engagement yet.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </>
  );
}
