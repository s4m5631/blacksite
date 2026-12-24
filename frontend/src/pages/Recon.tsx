import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, AssetRow, Json, Scan } from "../api";
import { Graph, ScanResult, SevBadge, Tag, WorkspaceBar, useScanRunner } from "../components";
import { useWorkspaces } from "../ui";

export default function Recon() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("top");
  const [discovery, setDiscovery] = useState(true);
  const [assets, setAssets] = useState<AssetRow[]>([]);
  const [topo, setTopo] = useState<{ nodes: Json[]; edges: Json[] }>({ nodes: [], edges: [] });
  const [history, setHistory] = useState<Scan[]>([]);
  const [picked, setPicked] = useState<Json | null>(null);
  const [detail, setDetail] = useState<Json | null>(null);

  const load = useCallback(async () => {
    if (!sel) { setAssets([]); setTopo({ nodes: [], edges: [] }); setHistory([]); return; }
    const [a, t, h] = await Promise.all([api.assetsList(sel.id), api.topology(sel.id), api.scans(sel.id)]);
    setAssets(a); setTopo(t); setHistory(h.filter((s) => s.kind === "recon"));
  }, [sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); setPicked(null); setDetail(null); }, [load]);
  const run = useScanRunner(sel, () => { load().catch(() => {}); });

  useEffect(() => {
    const id = picked?.id && String(picked.id).startsWith("asset:") ? Number(String(picked.id).split(":")[1]) : null;
    if (sel && id) api.asset(sel.id, id).then(setDetail).catch(() => setDetail(null)); else setDetail(null);
  }, [picked, sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps

  const submit = (e: FormEvent) => { e.preventDefault(); run.start("recon", target, { ports, discovery }); };
  const setCrit = async (a: AssetRow, v: number) => { if (sel) { await api.patchAsset(sel.id, a.id, { criticality: v }); load(); } };
  const hosts = assets.filter((a) => a.kind === "host");

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Infrastructure Reconnaissance</h1>
      <p className="text-mute max-w-prose">Host discovery and service identification with plain TCP connects. Limited to private and loopback lab ranges that are registered under Scope; paced by the workspace rate limit.</p>
      <WorkspaceBar ws={ws} />
      {sel && !sel.is_sample && (
        <form onSubmit={submit} className="panel p-3 flex flex-wrap items-center gap-3">
          <input className="input w-56" placeholder="192.168.56.0/24 or 127.0.0.1" value={target} onChange={(e) => setTarget(e.target.value)} required aria-label="Target range" />
          <input className="input w-56" placeholder="ports: top or 22,80,443" value={ports} onChange={(e) => setPorts(e.target.value)} aria-label="Ports" />
          <label className="flex items-center gap-1"><input type="checkbox" checked={discovery} onChange={(e) => setDiscovery(e.target.checked)} /> host discovery first</label>
          <button className="btn-primary" disabled={run.busy}>{sel.simulation_mode ? "Preview scan (simulation)" : "Run reconnaissance"}</button>
        </form>)}
      <ScanResult run={run} />
      <div className="grid lg:grid-cols-3 gap-3 items-start">
        <div className="lg:col-span-2 space-y-2">
          <h2 className="font-bold">Network topology</h2>
          {topo.nodes.length ? <Graph nodes={topo.nodes} edges={topo.edges} layout="topology" label="Network topology graph" onSelect={(d) => setPicked(d)} />
            : <p className="panel p-3 text-mute">No hosts discovered yet.</p>}
        </div>
        <section className="panel"><h3 className="panel-title">Selection</h3>
          <div className="p-3 space-y-1">
            {detail ? (<><div className="font-bold">{detail.hostname || detail.value}</div><div className="text-mute">{detail.value} · {detail.category}</div>
              {detail.services.map((s: Json) => <div key={s.id}>{s.port}/{s.name} <span className="text-mute text-xs">{s.banner}</span></div>)}
              {detail.findings.length > 0 && <div className="pt-1">{detail.findings.length} finding(s)</div>}</>)
              : <span className="text-mute">Click a host in the graph.</span>}
          </div></section>
      </div>
      <section className="panel">
        <h2 className="panel-title">Asset inventory ({assets.length})</h2>
        <div className="overflow-x-auto"><table className="w-full">
          <thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">Asset</th><th className="font-normal">Category</th><th className="font-normal">Services</th>
            <th className="font-normal">Findings</th><th className="font-normal">Criticality</th><th className="font-normal">Source</th></tr></thead>
          <tbody>{assets.map((a) => (
            <tr key={a.id} className="border-t border-line">
              <td className="px-3 py-1.5">{a.value}{a.hostname && <span className="text-mute"> ({a.hostname})</span>}</td><td>{a.category}</td><td>{a.services}</td>
              <td>{a.open_findings ? <>{a.open_findings} <SevBadge sev={a.worst_severity!} /></> : "–"}</td>
              <td><select className="input w-16 py-0.5" value={a.criticality} aria-label={`Criticality of ${a.value}`} disabled={sel?.is_sample}
                onChange={(e) => setCrit(a, Number(e.target.value))}>{[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</select></td>
              <td>{a.source === "sample" ? <Tag tone="amber">sample</Tag> : a.source}</td></tr>))}</tbody></table>
          {!assets.length && <p className="p-3 text-mute">No assets yet.</p>}</div>
        <p className="px-3 pb-2 text-mute text-xs">{hosts.length} host(s). Criticality (1-5) drives attack-path risk scoring.</p>
      </section>
      <section className="panel"><h2 className="panel-title">Scan history</h2>
        <ul className="divide-y divide-line">{history.map((s) => (
          <li key={s.id} className="px-3 py-1.5 flex flex-wrap gap-x-3"><span>#{s.id}</span><span>{s.target}</span><Tag tone={s.status === "completed" ? "green" : s.status === "failed" ? "red" : "amber"}>{s.status}</Tag>
            <span className="text-mute">{s.simulated ? "simulation" : "live"} · {s.finished_at ? new Date(s.finished_at).toLocaleString() : ""}</span></li>))}</ul>
        {!history.length && <p className="p-3 text-mute">No reconnaissance scans yet.</p>}</section>
    </div>
  );
}
