import { FormEvent, useEffect, useState } from "react";
import { api, Workspace } from "../api";
import { Tag } from "../components";
import { useMessage, useWorkspaces } from "../ui";

/** Updates instantly, asks before disabling simulation mode, and reverts if the server rejects the change. */
function SimulationToggle({ ws, save }: { ws: Workspace; save: (on: boolean) => Promise<boolean> }) {
  const [on, setOn] = useState(ws.simulation_mode);
  useEffect(() => setOn(ws.simulation_mode), [ws.id, ws.simulation_mode]);
  const change = async (v: boolean) => {
    if (!v && !window.confirm("Turn simulation mode off? Modules will be allowed to send real traffic to in-scope targets.")) return;
    setOn(v);
    if (!(await save(v))) setOn(!v);
  };
  return <label className="flex items-center gap-2"><input type="checkbox" checked={on} onChange={(e) => change(e.target.checked)} /> Simulation mode</label>;
}

export default function Workspaces() {
  const { list, sel, select, reload, loaded } = useWorkspaces();
  const { run, view } = useMessage();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");

  const create = (e: FormEvent) => { e.preventDefault(); run(async () => {
    const w = await api.createWorkspace(name, desc); setName(""); setDesc(""); await reload(w.id);
    return { tone: "ok", text: `Workspace "${w.name}" created in simulation mode.` }; }); };
  const patch = async (p: Parameters<typeof api.updateWorkspace>[1]): Promise<boolean> => {
    if (!sel) return false;
    let ok = false;
    await run(async () => { await api.updateWorkspace(sel.id, p); await reload(sel.id); ok = true; return { tone: "ok", text: "Workspace updated." }; });
    return ok;
  };

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Workspaces</h1>
      <p className="text-mute max-w-prose">A workspace is one assessment engagement. Scope, findings and reports all belong to a workspace.</p>
      {view}
      <div className="grid md:grid-cols-3 gap-3">
        <section className="panel self-start">
          <h2 className="panel-title">Your workspaces</h2>
          {loaded && list.length === 0 && <p className="p-3 text-mute">No workspaces yet. Create one below.</p>}
          <ul>{list.map((w) => (
            <li key={w.id}><button onClick={() => select(w.id)} aria-current={sel?.id === w.id ? "true" : undefined}
              className={`w-full text-left px-3 py-2 border-l-2 ${sel?.id === w.id ? "border-milbright bg-raised" : "border-transparent hover:bg-raised"}`}>{w.name} {w.is_sample && <Tag tone="amber">sample</Tag>}</button></li>
          ))}</ul>
          <div className="p-3 border-t border-line space-y-1">
            <button className="btn w-full" onClick={() => run(async () => { const w = await api.loadSample(); await reload(w.id); return { tone: "ok", text: "Sample workspace ready. It contains demonstration data, not scan results." }; })}>Load sample data</button>
            <p className="text-mute text-xs">Adds a clearly labelled demo workspace (fictional hosts) to explore every page. Scans are disabled in it.</p>
          </div>
          <form onSubmit={create} className="p-3 border-t border-line space-y-2">
            <input className="input" placeholder="Workspace name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} required aria-label="Workspace name" />
            <input className="input" placeholder="Description (optional)" value={desc} onChange={(e) => setDesc(e.target.value)} maxLength={2000} aria-label="Description" />
            <button className="btn-primary w-full">Create workspace</button>
          </form>
        </section>

        {sel && (
          <div className="md:col-span-2 space-y-3">
            <section className="panel">
              <h2 className="panel-title">{sel.name} {sel.is_sample && <Tag tone="amber">SAMPLE DATA</Tag>}</h2>
              <p className="p-3 text-mute">{sel.description || "No description."}</p>
            </section>
            <section className="panel">
              <h2 className="panel-title">Safety settings</h2>
              <div className="p-3 flex flex-wrap gap-4 items-center">
                <SimulationToggle ws={sel} save={(on) => patch({ simulation_mode: on })} />
                <label className="flex items-center gap-2">Max requests/s
                  <input type="number" min={0.1} max={20} step={0.5} className="input w-20" defaultValue={sel.max_rps} key={`r${sel.id}${sel.max_rps}`}
                    onBlur={(e) => { const n = Number(e.target.value); if (n !== sel.max_rps) patch({ max_rps: n }); }} /></label>
                <label className="flex items-center gap-2">Timeout (s)
                  <input type="number" min={1} max={60} className="input w-20" defaultValue={sel.timeout_seconds} key={`t${sel.id}${sel.timeout_seconds}`}
                    onBlur={(e) => { const n = Number(e.target.value); if (n !== sel.timeout_seconds) patch({ timeout_seconds: n }); }} /></label>
              </div>
              <p className="px-3 pb-3 text-mute text-xs">Enforced on every scan: with simulation on, scans only show a plan and send nothing; otherwise requests are paced at the rate limit and cut off at the timeout. The emergency stop and scope are re-checked before every request.</p>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
