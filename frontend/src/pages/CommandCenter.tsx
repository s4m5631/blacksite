import { useEffect, useState } from "react";
import { api, Dashboard } from "../api";

const outcomeColor: Record<string, string> = { ok: "text-milbright", denied: "text-amber", error: "text-crit" };

function Stat({ label, value, tone = "text-text" }: { label: string; value: string | number; tone?: string }) {
  return (
    <div className="panel px-3 py-3">
      <div className={`text-2xl font-bold ${tone}`}>{value}</div>
      <div className="text-mute text-xs mt-1">{label}</div>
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
  const total = Object.values(d.audit.outcomes).reduce((a, b) => a + b, 0);
  const kinds = Object.entries(d.targets.by_kind);

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Command Center</h1>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Stat label="Workspaces" value={d.workspaces} />
        <Stat label="Authorised targets" value={d.targets.total} />
        <Stat label="Actions blocked by scope" value={denied} tone={denied ? "text-amber" : "text-text"} />
        <Stat label="Audit chain" value={d.audit.chain_intact ? "intact" : "BROKEN"} tone={d.audit.chain_intact ? "text-milbright" : "text-crit"} />
      </div>

      <div className="grid md:grid-cols-3 gap-3">
        <section className="panel md:col-span-2">
          <h2 className="panel-title">Activity timeline</h2>
          {d.recent_activity.length === 0 ? (
            <p className="p-4 text-mute">No activity yet. Create a workspace, then register a target under Scope.</p>
          ) : (
            <ol className="divide-y divide-line max-h-96 overflow-y-auto">
              {d.recent_activity.map((a) => (
                <li key={a.id} className="px-3 py-2 flex flex-wrap sm:flex-nowrap gap-x-3">
                  <time className="text-mute shrink-0 w-20">{new Date(a.time).toLocaleTimeString()}</time>
                  <span className={`shrink-0 w-44 ${outcomeColor[a.outcome] ?? ""}`}>{a.action}</span>
                  <span className="text-mute break-all basis-full sm:basis-auto">{a.detail}</span>
                </li>
              ))}
            </ol>
          )}
        </section>

        <div className="space-y-3">
          <section className="panel">
            <h2 className="panel-title">Scope by type</h2>
            <div className="p-3 space-y-2">
              {kinds.length === 0 && <p className="text-mute">No targets registered.</p>}
              {kinds.map(([k, n]) => (
                <div key={k}>
                  <div className="flex justify-between"><span>{k}</span><span>{n}</span></div>
                  <div className="h-1.5 bg-ink mt-1"><div className="h-full bg-mil" style={{ width: `${(n / d.targets.total) * 100}%` }} /></div>
                </div>
              ))}
            </div>
          </section>
          <section className="panel">
            <h2 className="panel-title">System health</h2>
            <dl className="p-3 space-y-1">
              <div className="flex justify-between"><dt>Emergency stop</dt><dd className={d.emergency_stop ? "text-crit" : "text-milbright"}>{d.emergency_stop ? "engaged" : "clear"}</dd></div>
              <div className="flex justify-between"><dt>Audit entries (yours)</dt><dd>{total}</dd></div>
              <div className="flex justify-between"><dt>Block rate</dt><dd>{total ? Math.round((denied / total) * 100) : 0}%</dd></div>
            </dl>
          </section>
        </div>
      </div>

      <section className="panel">
        <h2 className="panel-title">Not built yet</h2>
        <p className="p-3 text-mute">Assets, vulnerability statistics and risk distribution appear here once the reconnaissance and vulnerability modules exist (stages 2–4). They show no numbers until then rather than sample data.</p>
      </section>
    </div>
  );
}
