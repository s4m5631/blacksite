import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, EvidenceRow, FindingRow } from "../api";
import { AuthImage, ScanResult, SevBadge, Tag, WorkspaceBar, useScanRunner } from "../components";
import { useMessage, useWorkspaces } from "../ui";

const CHECKS = ["headers", "cookies", "cors", "methods", "exposure", "tls", "input"];

export default function Vulns() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const { run: act, view } = useMessage();
  const [url, setUrl] = useState("");
  const [checks, setChecks] = useState<string[]>(CHECKS.filter((c) => c !== "input"));
  const [list, setList] = useState<FindingRow[]>([]);
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("open");
  const [open, setOpen] = useState<(FindingRow & { evidence: EvidenceRow[] }) | null>(null);
  const [note, setNote] = useState({ title: "", content: "" });

  const load = useCallback(async () => {
    if (!sel) return setList([]);
    setList(await api.findings(sel.id, `?${new URLSearchParams({ ...(sev && { severity: sev }), ...(status && { status }) })}`));
  }, [sel?.id, sev, status]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); setOpen(null); }, [load]);
  const scan = useScanRunner(sel, () => { load().catch(() => {}); });
  const nmap = useScanRunner(sel, () => { load().catch(() => {}); });
  const [caps, setCaps] = useState<{ available: boolean; version: string | null } | null>(null);
  const [nm, setNm] = useState({ target: "", ports: "top", scripts: true });
  useEffect(() => { api.capabilities().then((c) => setCaps(c.nmap)).catch(() => setCaps(null)); }, []);
  const submitNmap = (e: FormEvent) => { e.preventDefault(); nmap.start("nmap", nm.target, { ports: nm.ports, ...(nm.scripts ? {} : { scripts: [] }) }); };
  const openFinding = (id: number) => sel && api.finding(sel.id, id).then(setOpen);
  const toggle = (c: string) => setChecks((cur) => (cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]));
  const submit = (e: FormEvent) => { e.preventDefault(); scan.start("vuln", url, { checks }); };

  const counts = list.reduce<Record<string, number>>((m, f) => ({ ...m, [f.severity]: (m[f.severity] ?? 0) + 1 }), {});
  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Vulnerability Intelligence</h1>
      <p className="text-mute max-w-prose">Safe, non-destructive checks: security headers, cookies, CORS, HTTP methods, exposed files, TLS. Each finding has a severity, a confidence score and stored evidence. Input-validation checks run only against private/loopback lab targets.</p>
      <WorkspaceBar ws={ws} />
      {sel && !sel.is_sample && (
        <form onSubmit={submit} className="panel p-3 space-y-2">
          <div className="flex flex-wrap items-center gap-3">
            <input className="input flex-1 min-w-64" placeholder="https://app.example.com/ or http://127.0.0.1:8099/vuln/xss?name=guest" value={url} onChange={(e) => setUrl(e.target.value)} required aria-label="URL to assess" />
            <button className="btn-primary" disabled={scan.busy}>{sel.simulation_mode ? "Preview scan (simulation)" : "Run checks"}</button>
          </div>
          <div className="flex flex-wrap gap-4">{CHECKS.map((c) => (
            <label key={c} className="flex items-center gap-1"><input type="checkbox" checked={checks.includes(c)} onChange={() => toggle(c)} /> {c}{c === "input" && <span className="text-mute text-xs"> (lab only; needs ?param=)</span>}</label>))}</div>
        </form>)}
      <ScanResult run={scan} name="Vulnerability scan result" />
      {sel && !sel.is_sample && (
        <form onSubmit={submitNmap} className="panel p-3 space-y-2">
          <h2 className="font-bold">Nmap service and version scan</h2>
          <p className="text-mute text-xs max-w-prose">Identifies services and versions with Nmap, using only its safe scripts, TCP connects and your workspace rate limit. Limited to private/loopback ranges inside your scope. BLACKSITE does not match versions against CVE databases: compare them yourself.</p>
          {caps && !caps.available ? <p className="text-amber">Nmap is not installed on the server (macOS: brew install nmap).</p> : (
            <div className="flex flex-wrap items-center gap-3">
              <input className="input w-56" placeholder="192.168.56.0/24 or 127.0.0.1" value={nm.target} onChange={(e) => setNm({ ...nm, target: e.target.value })} required aria-label="Nmap target range" />
              <input className="input w-44" placeholder="ports: top or 22,80" value={nm.ports} onChange={(e) => setNm({ ...nm, ports: e.target.value })} aria-label="Nmap ports" />
              <label className="flex items-center gap-1"><input type="checkbox" checked={nm.scripts} onChange={(e) => setNm({ ...nm, scripts: e.target.checked })} /> safe scripts</label>
              <button className="btn-primary" disabled={nmap.busy}>{sel.simulation_mode ? "Preview Nmap scan (simulation)" : "Run Nmap scan"}</button>
              {caps?.version && <span className="text-mute text-xs">{caps.version.split("(")[0]}</span>}
            </div>)}
        </form>)}
      <ScanResult run={nmap} name="Nmap scan result" />
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="font-bold">Findings ({list.length})</h2>
        {["critical", "high", "medium", "low", "info"].map((s) => counts[s] ? <span key={s} className="flex items-center gap-1"><SevBadge sev={s} /> {counts[s]}</span> : null)}
        <select className="input w-auto ml-auto" aria-label="Severity filter" value={sev} onChange={(e) => setSev(e.target.value)}>
          <option value="">all severities</option>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-auto" aria-label="Status filter" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">any status</option>{["open", "accepted", "false_positive", "fixed"].map((s) => <option key={s}>{s}</option>)}</select>
      </div>
      <div className="grid lg:grid-cols-5 gap-3 items-start">
        <section className="panel lg:col-span-3 overflow-x-auto">
          <table className="w-full"><thead><tr className="text-mute text-left"><th className="px-3 py-1.5 font-normal">Severity</th><th className="font-normal">Finding</th><th className="font-normal">Conf.</th><th className="font-normal">Risk</th><th className="font-normal">Asset</th></tr></thead>
            <tbody>{list.map((f) => (
              <tr key={f.id} onClick={() => openFinding(f.id)} className={`border-t border-line cursor-pointer hover:bg-raised ${open?.id === f.id ? "bg-raised" : ""}`}>
                <td className="px-3 py-1.5"><SevBadge sev={f.severity} /></td>
                <td className="pr-2"><button className="text-left underline decoration-dotted" onClick={(e) => { e.stopPropagation(); openFinding(f.id); }}>{f.title}</button>
                  {f.verified && <span className="text-milbright text-xs"> ✓verified</span>}{f.source === "sample" && <> <Tag tone="amber">sample</Tag></>}</td>
                <td>{f.confidence}%</td><td>{f.risk_score}</td><td className="text-mute">{f.asset}</td></tr>))}</tbody></table>
          {!list.length && <p className="p-3 text-mute">No findings match. Run checks, or change the filters.</p>}
        </section>
        <section className="panel lg:col-span-2" aria-live="polite">
          <h3 className="panel-title">Finding detail</h3>
          {open ? (
            <div className="p-3 space-y-2">
              <div className="flex items-center gap-2"><SevBadge sev={open.severity} /><b>{open.title}</b></div>
              <div className="text-mute text-xs">confidence {open.confidence}% · risk {open.risk_score}/10 · {open.verified ? "verified (directly observed)" : "inferred, not verified"} · rule {open.rule_id}</div>
              <div className="break-all text-mute">{open.location}</div>
              <p className="whitespace-pre-wrap">{open.description}</p>
              <p><b className="text-milbright">Remediation.</b> {open.remediation}</p>
              <label className="flex items-center gap-2">Status
                <select className="input w-auto" aria-label="Finding status" value={open.status} onChange={(e) => act(async () => { await api.setFindingStatus(sel!.id, open.id, e.target.value); await openFinding(open.id); await load(); return { tone: "ok", text: "Status updated." }; })}>
                  {["open", "accepted", "false_positive", "fixed"].map((s) => <option key={s}>{s}</option>)}</select></label>
              {view}
              <h4 className="font-bold pt-1">Evidence ({open.evidence.length})</h4>
              {open.evidence.map((e) => (
                <div key={e.id} className="border border-line p-2">
                  <div className="text-xs text-mute">{e.title} · {e.kind} · sha256 {e.sha256.slice(0, 12)}…{e.source === "sample" && " · sample"}</div>
                  {e.has_image ? <AuthImage path={`/api/workspaces/${sel!.id}/evidence/${e.id}/image`} alt={e.title} />
                    : <pre className="whitespace-pre-wrap break-all text-xs max-h-56 overflow-auto">{e.content}</pre>}
                </div>))}
              {!sel?.is_sample && (<>
                <form className="space-y-1" onSubmit={(ev) => { ev.preventDefault(); act(async () => { await api.addNote(sel!.id, open.id, note.title, note.content); setNote({ title: "", content: "" }); await openFinding(open.id); return { tone: "ok", text: "Note added." }; }); }}>
                  <input className="input" placeholder="Note title" value={note.title} onChange={(e) => setNote({ ...note, title: e.target.value })} required maxLength={200} aria-label="Evidence title" />
                  <textarea className="input" rows={2} placeholder="What you verified by hand" value={note.content} onChange={(e) => setNote({ ...note, content: e.target.value })} required aria-label="Evidence note" />
                  <button className="btn">Add note</button></form>
                <label className="block text-mute text-xs">Attach a screenshot (PNG, up to 2 MB)
                  <input type="file" accept="image/png" className="block mt-1" onChange={(e) => { const f = e.target.files?.[0]; if (f) act(async () => { await api.addScreenshot(sel!.id, open.id, f, f.name); await openFinding(open.id); return { tone: "ok", text: "Screenshot attached." }; }); e.target.value = ""; }} /></label>
              </>)}
            </div>) : <p className="p-3 text-mute">Select a finding to see its evidence and remediation.</p>}
        </section>
      </div>
    </div>
  );
}
