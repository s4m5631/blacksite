import { FormEvent, useEffect, useState } from "react";
import { api, Target } from "../api";
import { useMessage, useWorkspaces } from "../ui";

export default function Scope() {
  const { list, sel, select, loaded } = useWorkspaces();
  const { run, view, setMsg } = useMessage();
  const [targets, setTargets] = useState<Target[]>([]);
  const [val, setVal] = useState(""); const [note, setNote] = useState(""); const [conf, setConf] = useState(false);
  const [cand, setCand] = useState("");

  // Reload targets when the workspace changes; ignore answers that arrive after a newer selection.
  useEffect(() => {
    if (!sel) { setTargets([]); return; }
    let stale = false;
    api.targets(sel.id).then((t) => { if (!stale) setTargets(t); }).catch((e) => setMsg({ tone: "bad", text: e.message }));
    return () => { stale = true; };
  }, [sel?.id]);

  const add = (e: FormEvent) => { e.preventDefault(); if (!sel) return; run(async () => {
    const t = await api.addTarget(sel.id, val, note, conf);
    setTargets(await api.targets(sel.id)); setVal(""); setNote(""); setConf(false);
    return { tone: "ok", text: `Registered ${t.kind} ${t.value}.` }; }); };
  const check = (e: FormEvent) => { e.preventDefault(); if (!sel) return; run(async () => {
    const r = await api.scopeCheck(sel.id, cand);
    return { tone: r.allowed ? "ok" : "warn", text: `${r.allowed ? "In scope" : "Out of scope"}: ${r.reason}` }; }); };
  const remove = (t: Target) => sel && run(async () => {
    await api.removeTarget(sel.id, t.id); setTargets(await api.targets(sel.id)); return { tone: "ok", text: `Removed ${t.value}.` }; });

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Scope Management</h1>
      <p className="text-mute max-w-prose">Only registered targets can ever be touched. Each one needs a written authorisation basis and your confirmation, and every decision is audit-logged.</p>
      {loaded && list.length === 0 ? <p className="text-mute">Create a workspace first (Workspaces).</p> : (
        <>
          <label className="flex items-center gap-2">Workspace
            <select className="input w-auto" aria-label="Workspace" value={sel?.id ?? ""} onChange={(e) => select(Number(e.target.value))}>
              {list.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
            </select></label>
          {view}
          {sel && (
            <div className="grid lg:grid-cols-2 gap-3 items-start">
              <section className="panel lg:col-span-2">
                <h2 className="panel-title">Authorised targets</h2>
                {targets.length === 0 ? <p className="p-3 text-mute">Nothing is in scope. No module can touch any target until you register one.</p> : (
                  <div className="overflow-x-auto"><table className="w-full">
                    <thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">Type</th><th className="font-normal">Value</th><th className="font-normal">Authorisation</th><th /></tr></thead>
                    <tbody>{targets.map((t) => (
                      <tr key={t.id} className="border-t border-line"><td className="px-3 py-1.5">{t.kind}</td><td className="pr-3">{t.value}</td><td className="text-mute pr-3">{t.authorization_note}</td>
                        <td className="text-right pr-3"><button className="text-crit underline" aria-label={`Remove ${t.value}`} onClick={() => remove(t)}>Remove</button></td></tr>
                    ))}</tbody></table></div>)}
              </section>
              <section className="panel">
                <h2 className="panel-title">Register a target</h2>
                <form onSubmit={add} className="p-3 space-y-2">
                  <input className="input" placeholder="example.com, 192.168.56.10 or 192.168.56.0/24" value={val} onChange={(e) => setVal(e.target.value)} maxLength={255} required aria-label="Target" />
                  <input className="input" placeholder="Who authorised testing, and on what basis?" value={note} onChange={(e) => setNote(e.target.value)} minLength={10} maxLength={1000} required aria-label="Authorisation note" />
                  <label className="flex gap-2 items-start"><input type="checkbox" checked={conf} onChange={(e) => setConf(e.target.checked)} className="mt-0.5" />
                    <span>I confirm I own this target or have written permission to test it.</span></label>
                  <button className="btn-primary">Register target</button>
                </form>
              </section>
              <section className="panel">
                <h2 className="panel-title">Scope check (contacts nothing)</h2>
                <form onSubmit={check} className="p-3 flex gap-2">
                  <input className="input" placeholder="https://app.example.com or 10.0.0.5:8080" value={cand} onChange={(e) => setCand(e.target.value)} maxLength={2048} required aria-label="Candidate to check" />
                  <button className="btn">Check</button>
                </form>
              </section>
            </div>
          )}
        </>
      )}
    </div>
  );
}
