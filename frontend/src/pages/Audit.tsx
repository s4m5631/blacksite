import { useEffect, useState } from "react";
import { api, AuditRow } from "../api";
import { useWorkspaces } from "../ui";

export default function Audit() {
  const { list: ws, sel, select } = useWorkspaces();
  const id = sel?.id ?? null;
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!id) { setRows([]); return; }
    let stale = false;
    api.audit(id).then((r) => { if (!stale) setRows(r); }).catch((e) => setErr(e.message));
    return () => { stale = true; };
  }, [id]);

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Audit Log</h1>
      <p className="text-mute max-w-prose">Every login, scope decision and safety change is recorded. Each entry stores a hash that includes the previous entry, so edits are detectable.</p>
      {err && <div role="alert" className="text-crit">{err}</div>}
      {ws.length === 0 ? <p className="text-mute">Create a workspace first; its activity will be listed here.</p> : (
        <>
          <select className="input w-auto" value={id ?? ""} onChange={(e) => select(Number(e.target.value))} aria-label="Workspace">
            {ws.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
          </select>
          <div className="panel overflow-x-auto">
            <table className="w-full"><thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">Time</th><th className="font-normal">Action</th><th className="font-normal">Outcome</th><th className="font-normal">Detail</th><th className="font-normal">Hash</th></tr></thead>
              <tbody>{rows.map((r) => (
                <tr key={r.id} className="border-t border-line align-top">
                  <td className="px-3 py-1.5 whitespace-nowrap text-mute">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="pr-3">{r.action}</td><td className={`pr-3 ${r.outcome === "denied" ? "text-amber" : "text-milbright"}`}>{r.outcome}</td>
                  <td className="text-mute break-all pr-3">{r.detail}</td><td className="text-mute pr-3">{r.entry_hash.slice(0, 10)}</td></tr>))}
              </tbody></table>
            {rows.length === 0 && <p className="p-3 text-mute">No entries for this workspace yet.</p>}
          </div>
        </>
      )}
    </div>
  );
}
