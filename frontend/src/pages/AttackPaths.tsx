import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, AssetRow, Json } from "../api";
import { Graph, Tag, WorkspaceBar } from "../components";
import { useMessage, useWorkspaces } from "../ui";

export default function AttackPaths() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const { run, view } = useMessage();
  const [data, setData] = useState<Json | null>(null);
  const [minCrit, setMinCrit] = useState(1);
  const [picked, setPicked] = useState<{ d: Json; kind: "node" | "edge" } | null>(null);
  const [assets, setAssets] = useState<AssetRow[]>([]);
  const [ids, setIds] = useState<Json[]>([]);
  const [links, setLinks] = useState<Json[]>([]);
  const [idf, setIdf] = useState({ name: "", kind: "user" });
  const [perm, setPerm] = useState({ identity: 0, asset: 0, level: "read", note: "", verified: false });
  const [lnk, setLnk] = useState({ src: 0, dst: 0, kind: "network_reach", note: "", verified: false });

  const load = useCallback(async () => {
    if (!sel) return;
    const [g, a, i, l] = await Promise.all([api.attackPaths(sel.id, minCrit), api.assetsList(sel.id), api.identities(sel.id), api.links(sel.id)]);
    setData(g); setAssets(a); setIds(i); setLinks(l); setPicked(null);
  }, [sel?.id, minCrit]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); }, [load]);
  const edit = (fn: () => Promise<unknown>, ok: string) => run(async () => { await fn(); await load(); return { tone: "ok", text: ok }; });
  const label = (id: number) => assets.find((a) => a.id === id)?.hostname || assets.find((a) => a.id === id)?.value || `#${id}`;
  const editable = sel && !sel.is_sample;

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Attack Path Intelligence</h1>
      <p className="text-mute max-w-prose">Assets, services, findings and identities as a graph, with the likeliest routes to each asset. <b className="text-milbright">Solid green</b> edges were observed or demonstrated (verified); <b className="text-amber">dashed amber</b> edges are inferred or declared (potential). Every edge carries its evidence. An exposed service alone is not a path.</p>
      <WorkspaceBar ws={ws} />
      {view}
      {data && (
        <>
          <div className="flex flex-wrap items-center gap-3 text-mute">
            <span>{data.stats.nodes} nodes · {data.stats.edges} edges · {data.stats.paths} path(s) · {data.stats.verified_paths} verified</span>
            <label className="flex items-center gap-2 ml-auto">Only assets with criticality ≥
              <select className="input w-16" value={minCrit} onChange={(e) => setMinCrit(Number(e.target.value))}>{[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</select></label>
          </div>
          <div className="grid lg:grid-cols-3 gap-3 items-start">
            <div className="lg:col-span-2">
              {data.nodes.length > 1 ? <Graph nodes={data.nodes} edges={data.edges} layout="attack" height={520} label="Attack graph" onSelect={(d, k) => setPicked(d && k ? { d, kind: k } : null)} />
                : <p className="panel p-3 text-mute">Nothing to draw yet: run scans or add assets first.</p>}
              <p className="text-xs text-mute pt-1">◆ attacker · ▭ asset · ● service · ▲ finding · ⬢ identity · thick edges are on a ranked path</p>
            </div>
            <section className="panel" aria-live="polite"><h2 className="panel-title">Selection</h2>
              <div className="p-3 space-y-1">
                {picked?.kind === "edge" && (<>
                  <div><Tag tone={picked.d.status === "verified" ? "green" : "amber"}>{picked.d.status}</Tag> <b>{picked.d.label}</b></div>
                  <div className="text-mute text-xs">cost {picked.d.cost} · likelihood {picked.d.likelihood}</div>
                  <h3 className="font-bold pt-1">Evidence</h3>
                  {(picked.d.evidence as Json[]).map((e, i) => <p key={i} className="text-xs"><span className="text-mute">{e.kind}:</span> {e.text}</p>)}</>)}
                {picked?.kind === "node" && (<><div className="font-bold">{picked.d.label}</div><div className="text-mute text-xs">{picked.d.type}</div>
                  <pre className="text-xs whitespace-pre-wrap">{JSON.stringify(picked.d.data ?? {}, null, 1)}</pre></>)}
                {!picked && <span className="text-mute">Click a node or an edge to see what it rests on.</span>}
              </div></section>
          </div>
          <section className="panel"><h2 className="panel-title">Ranked paths</h2>
            <div className="divide-y divide-line">{(data.paths as Json[]).map((p, i) => (
              <div key={i} className="p-3 space-y-1">
                <div className="flex items-center gap-2"><b>#{i + 1} → {p.target_label}</b><Tag tone={p.status === "verified" ? "green" : "amber"}>{p.status}</Tag><span className="text-amber font-bold">risk {p.risk}/10</span><span className="text-mute text-xs">criticality {p.criticality} · {p.length} steps · likelihood {p.likelihood}</span></div>
                <ol className="list-decimal pl-5 text-xs space-y-0.5">{(p.steps as Json[]).map((s) => <li key={s.edge}>{s.from} → <i>{s.label}</i> → {s.to} <span className={s.status === "verified" ? "text-milbright" : "text-amber"}>[{s.status}]</span> <span className="text-mute">{s.evidence[0].text.slice(0, 110)}</span></li>)}</ol>
              </div>))}
              {!data.paths.length && <p className="p-3 text-mute">No attack paths could be derived from the recorded data.</p>}</div>
            <p className="px-3 pb-2 text-xs text-mute">risk = 10 × criticality/5 × product of edge likelihoods (verified 1.0, potential 0.5; finding edges also × confidence × severity factor). Details: docs/ARCHITECTURE.md.</p>
          </section>
          {editable && (
            <div className="grid lg:grid-cols-3 gap-3 items-start">
              <section className="panel"><h2 className="panel-title">Identities ({ids.length})</h2>
                <ul className="divide-y divide-line">{ids.map((i) => (
                  <li key={i.id} className="px-3 py-1.5"><div className="flex items-center gap-2"><b>{i.name}</b><span className="text-mute text-xs">{i.kind}</span>
                    <button className="ml-auto text-crit underline text-xs" onClick={() => edit(() => api.delIdentity(sel!.id, i.id), "Identity removed.")}>remove</button></div>
                    {i.permissions.map((p: Json) => <div key={p.id} className="text-xs text-mute">{p.level} on {label(p.asset_id)} {p.verified ? "✓" : "(unverified)"}</div>)}</li>))}</ul>
                <form className="p-3 border-t border-line space-y-1" onSubmit={(e: FormEvent) => { e.preventDefault(); edit(() => api.addIdentity(sel!.id, idf), "Identity added."); setIdf({ ...idf, name: "" }); }}>
                  <input className="input" placeholder="Name (e.g. svc-backup)" value={idf.name} onChange={(e) => setIdf({ ...idf, name: e.target.value })} required aria-label="Identity name" />
                  <select className="input" value={idf.kind} onChange={(e) => setIdf({ ...idf, kind: e.target.value })} aria-label="Identity kind"><option>user</option><option>service_account</option><option>role</option></select>
                  <button className="btn">Add identity</button></form></section>
              <section className="panel"><h2 className="panel-title">Grant a permission</h2>
                <form className="p-3 space-y-1" onSubmit={(e: FormEvent) => { e.preventDefault(); edit(() => api.addPermission(sel!.id, perm.identity, { asset_id: perm.asset, level: perm.level, note: perm.note, verified: perm.verified }), "Permission added."); }}>
                  <select className="input" value={perm.identity} onChange={(e) => setPerm({ ...perm, identity: Number(e.target.value) })} required aria-label="Identity"><option value="">identity…</option>{ids.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}</select>
                  <select className="input" value={perm.asset} onChange={(e) => setPerm({ ...perm, asset: Number(e.target.value) })} required aria-label="Asset"><option value="">asset…</option>{assets.map((a) => <option key={a.id} value={a.id}>{a.hostname || a.value}</option>)}</select>
                  <select className="input" value={perm.level} onChange={(e) => setPerm({ ...perm, level: e.target.value })} aria-label="Access level"><option>read</option><option>write</option><option>admin</option></select>
                  <input className="input" placeholder="Evidence / basis (required)" minLength={10} value={perm.note} onChange={(e) => setPerm({ ...perm, note: e.target.value })} required aria-label="Basis" />
                  <label className="flex items-center gap-2"><input type="checkbox" checked={perm.verified} onChange={(e) => setPerm({ ...perm, verified: e.target.checked })} /> I verified this</label>
                  <button className="btn">Add permission</button></form></section>
              <section className="panel"><h2 className="panel-title">Asset links ({links.length})</h2>
                <ul className="divide-y divide-line">{links.map((l) => (
                  <li key={l.id} className="px-3 py-1.5 text-xs">{label(l.src_asset_id)} → {label(l.dst_asset_id)} <span className="text-mute">{l.kind} {l.verified ? "✓" : "(unverified)"}</span>
                    <button className="ml-2 text-crit underline" onClick={() => edit(() => api.delLink(sel!.id, l.id), "Link removed.")}>remove</button></li>))}</ul>
                <form className="p-3 border-t border-line space-y-1" onSubmit={(e: FormEvent) => { e.preventDefault(); edit(() => api.addLink(sel!.id, { src_asset_id: lnk.src, dst_asset_id: lnk.dst, kind: lnk.kind, note: lnk.note, verified: lnk.verified }), "Link added."); }}>
                  <select className="input" value={lnk.src} onChange={(e) => setLnk({ ...lnk, src: Number(e.target.value) })} required aria-label="From asset"><option value="">from…</option>{assets.map((a) => <option key={a.id} value={a.id}>{a.hostname || a.value}</option>)}</select>
                  <select className="input" value={lnk.dst} onChange={(e) => setLnk({ ...lnk, dst: Number(e.target.value) })} required aria-label="To asset"><option value="">to…</option>{assets.map((a) => <option key={a.id} value={a.id}>{a.hostname || a.value}</option>)}</select>
                  <select className="input" value={lnk.kind} onChange={(e) => setLnk({ ...lnk, kind: e.target.value })} aria-label="Link kind"><option value="network_reach">network reach</option><option value="trust">trust</option></select>
                  <input className="input" placeholder="Basis (required)" minLength={10} value={lnk.note} onChange={(e) => setLnk({ ...lnk, note: e.target.value })} required aria-label="Link basis" />
                  <label className="flex items-center gap-2"><input type="checkbox" checked={lnk.verified} onChange={(e) => setLnk({ ...lnk, verified: e.target.checked })} /> I verified this</label>
                  <button className="btn">Add link</button></form></section>
            </div>)}
        </>)}
    </div>
  );
}
