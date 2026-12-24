import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Json } from "../api";
import { Tag, WorkspaceBar } from "../components";
import { useMessage, useWorkspaces } from "../ui";

export default function Reports() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const { run, view } = useMessage();
  const [list, setList] = useState<Json[]>([]);
  const [title, setTitle] = useState("Security assessment report");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => { setList(sel ? await api.reports(sel.id) : []); }, [sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); }, [load]);
  const generate = (e: FormEvent) => { e.preventDefault(); setBusy(true); run(async () => { const r = await api.makeReport(sel!.id, title); await load(); return { tone: "ok", text: `Report #${r.id} generated (${r.summary.rating}).` }; }).finally(() => setBusy(false)); };

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Reporting</h1>
      <p className="text-mute max-w-prose">Professional PDF reports with an executive summary, scope and methodology, assessment history, assets, technical findings with evidence and screenshots, remediation advice and attack paths. A report states only what is stored; reports from sample data are watermarked.</p>
      <WorkspaceBar ws={ws} />
      {view}
      {sel && (
        <form onSubmit={generate} className="panel p-3 flex flex-wrap items-center gap-3">
          <input className="input flex-1 min-w-64" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} required aria-label="Report title" />
          <button className="btn-primary" disabled={busy}>{busy ? "Generating…" : "Generate PDF report"}</button>
        </form>)}
      <section className="panel"><h2 className="panel-title">Report history ({list.length})</h2>
        <table className="w-full"><thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">#</th><th className="font-normal">Title</th><th className="font-normal">Created</th><th className="font-normal">Rating</th><th className="font-normal">Findings</th><th className="font-normal">SHA-256</th><th /></tr></thead>
          <tbody>{list.map((r) => (
            <tr key={r.id} className="border-t border-line">
              <td className="px-3 py-1.5">{r.id}</td><td>{r.title} {r.includes_sample && <Tag tone="amber">SAMPLE DATA</Tag>}</td><td>{new Date(r.created_at).toLocaleString()}</td>
              <td>{r.summary.rating}</td><td>{Object.values(r.summary.findings as Record<string, number>).reduce((a, b) => a + b, 0)}</td><td className="text-mute">{r.sha256.slice(0, 12)}…</td>
              <td className="text-right pr-3"><button className="btn" onClick={() => run(async () => { await api.download(`/api/workspaces/${sel!.id}/reports/${r.id}/download`, `blacksite-report-${r.id}.pdf`); })}>Download PDF</button></td></tr>))}</tbody></table>
        {!list.length && <p className="p-3 text-mute">No reports yet.</p>}
      </section>
    </div>
  );
}
