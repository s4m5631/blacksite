import { useEffect, useState } from "react";
import { api, Dashboard } from "../api";
import { SEV_COLOR, Tag } from "../components";

const outcomeColor: Record<string, string> = { ok: "text-milbright", denied: "text-amber", error: "text-crit" };
const SEVS = ["critical", "high", "medium", "low", "info"];

function Stat({ label, value, tone = "text-text", sub }: { label: string; value: string | number; tone?: string; sub?: string }) {
  return (
    <div className="panel px-3 py-3">
      <div className={`text-2xl font-bold ${tone}`}>{value}</div>
      <div className="text-mute text-xs mt-1">{label}</div>
      {sub && <div className="text-mute text-xs">{sub}</div>}
    </div>
  );
}

function Bars({ rows, total, color }: { rows: [string, number][]; total: number; color: (k: string) => string }) {
  return (
    <div className="p-3 space-y-2">
      {rows.map(([k, n]) => (
        <div key={k}>
          <div className="flex justify-between"><span>{k}</span><span>{n}</span></div>
          <div className="h-1.5 bg-ink mt-1" role="img" aria-label={`${k}: ${n}`}><div className="h-full" style={{ width: `${total ? (n / total) * 100 : 0}%`, background: color(k) }} /></div>
        </div>))}
    </div>
  );
}

export default function CommandCenter() {
  const [d, setD] = useState<Dashboard | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api.dashboard().then(setD).catch((e) => setErr(e.message));
    load(); const t = setInterval(load, 10000); return () => clearInterval(t);
  }, []);
  if (err) return <div role="alert" className="text-crit">{err}</div>;
  if (!d) return <div className="text-mute">Loading…</div>;

  const denied = d.audit.outcomes.denied ?? 0;
  const f = d.findings;
  const riskBins = Object.entries(f.risk_distribution);
  const sample = d.assessments.some((a) => a.is_sample);

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Command Center</h1>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <Stat label="Workspaces" value={d.workspaces} />
        <Stat label="Discovered assets" value={d.assets.total} sub={`${d.assets.services} services`} />
        <Stat label="Open findings" value={f.open} tone={f.by_severity.critical || f.by_severity.high ? "text-crit" : f.open ? "text-amber" : "text-text"} sub={`${f.verified} verified`} />
        <Stat label="Actions blocked by scope" value={denied} tone={denied ? "text-amber" : "text-text"} />
        <Stat label="Audit chain" value={d.audit.chain_intact ? "intact" : "BROKEN"} tone={d.audit.chain_intact ? "text-milbright" : "text-crit"} />
      </div>
      {sample && <p className="text-amber text-xs">Includes SAMPLE DATA from the demo workspace: fictional hosts and findings, not scan results.</p>}

      <div className="grid md:grid-cols-3 gap-3">
        <section className="panel">
          <h2 className="panel-title">Vulnerabilities by severity</h2>
          {f.open ? <Bars rows={SEVS.map((s) => [s, f.by_severity[s] ?? 0] as [string, number])} total={f.open} color={(k) => SEV_COLOR[k]} />
            : <p className="p-3 text-mute">No open findings. Run a vulnerability scan, or load the sample data (Workspaces).</p>}
        </section>
        <section className="panel">
          <h2 className="panel-title">Risk distribution (0-10)</h2>
          {f.open ? <Bars rows={riskBins} total={f.open} color={(k) => ({ "0-2.5": "#6b8f4e", "2.5-5": "#d9a441", "5-7.5": "#d96a3f", "7.5-10": "#d1493f" } as Record<string, string>)[k]} />
            : <p className="p-3 text-mute">Risk = severity × confidence.</p>}
        </section>
        <section className="panel">
          <h2 className="panel-title">Assets by category</h2>
          {d.assets.total ? <Bars rows={Object.entries(d.assets.by_category)} total={d.assets.total} color={() => "#6b8f4e"} />
            : <p className="p-3 text-mute">No assets discovered yet.</p>}
        </section>
      </div>

      <div className="grid md:grid-cols-3 gap-3">
        <section className="panel md:col-span-2">
          <h2 className="panel-title">Assessments</h2>
          {d.assessments.length === 0 ? <p className="p-3 text-mute">No workspaces yet. Create one under Workspaces, or load the sample data.</p> : (
            <div className="overflow-x-auto"><table className="w-full">
              <thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">Workspace</th><th className="font-normal">Assets</th><th className="font-normal">Open findings</th><th className="font-normal">Mode</th><th className="font-normal">Last scan</th></tr></thead>
              <tbody>{d.assessments.map((a) => (
                <tr key={a.id} className="border-t border-line">
                  <td className="px-3 py-1.5">{a.name} {a.is_sample && <Tag tone="amber">sample</Tag>}</td><td>{a.assets}</td><td>{a.open_findings}</td>
                  <td>{a.simulation_mode ? "simulation" : <span className="text-crit">live</span>}</td>
                  <td className="text-mute">{a.last_scan ? `${a.last_scan.kind} · ${a.last_scan.status}` : "–"}</td></tr>))}</tbody></table></div>)}
        </section>
        <section className="panel">
          <h2 className="panel-title">System health</h2>
          <dl className="p-3 space-y-1">
            <div className="flex justify-between"><dt>Database</dt><dd className={d.health.database ? "text-milbright" : "text-crit"}>{d.health.database ? "ok" : "unavailable"}</dd></div>
            <div className="flex justify-between"><dt>Schema revision</dt><dd>{d.health.schema_revision}</dd></div>
            <div className="flex justify-between"><dt>Emergency stop</dt><dd className={d.emergency_stop ? "text-crit" : "text-milbright"}>{d.emergency_stop ? "engaged" : "clear"}</dd></div>
            <div className="flex justify-between"><dt>Scans running</dt><dd>{d.health.scans_running}</dd></div>
            <div className="flex justify-between"><dt>Exploit lab</dt><dd>{d.health.lab ? "running" : "stopped"}</dd></div>
            <div className="flex justify-between"><dt>Version</dt><dd>{d.version}</dd></div>
          </dl>
        </section>
      </div>

      <div className="grid md:grid-cols-3 gap-3">
        <section className="panel">
          <h2 className="panel-title">Recent operations</h2>
          {d.recent_scans.length === 0 ? <p className="p-3 text-mute">No scans yet.</p> : (
            <ul className="divide-y divide-line">{d.recent_scans.map((s) => (
              <li key={s.id} className="px-3 py-1.5">
                <div className="flex items-center gap-2"><b>{s.kind}</b><Tag tone={s.status === "completed" ? "green" : s.status === "failed" ? "red" : "amber"}>{s.status}</Tag>{s.simulated && <span className="text-mute text-xs">simulation</span>}</div>
                <div className="text-mute text-xs break-all">{s.target}</div></li>))}</ul>)}
        </section>
        <section className="panel md:col-span-2">
          <h2 className="panel-title">Activity timeline</h2>
          {d.recent_activity.length === 0 ? <p className="p-3 text-mute">No activity yet. Create a workspace, then register a target under Scope.</p> : (
            <ol className="divide-y divide-line max-h-96 overflow-y-auto">
              {d.recent_activity.map((a) => (
                <li key={a.id} className="px-3 py-2 flex flex-wrap sm:flex-nowrap gap-x-3">
                  <time className="text-mute shrink-0 w-20">{new Date(a.time).toLocaleTimeString()}</time>
                  <span className={`shrink-0 w-44 ${outcomeColor[a.outcome] ?? ""}`}>{a.action}</span>
                  <span className="text-mute break-all basis-full sm:basis-auto">{a.detail}</span>
                </li>))}
            </ol>)}
        </section>
      </div>
     
    </div>
  );
}
