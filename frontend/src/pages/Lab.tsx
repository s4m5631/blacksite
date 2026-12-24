import { useCallback, useEffect, useState } from "react";
import { api, Json } from "../api";
import { Tag, WorkspaceBar } from "../components";
import { useMessage, useWorkspaces } from "../ui";

export default function Lab() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const { run, view } = useMessage();
  const [st, setSt] = useState<Json | null>(null);
  const [port, setPort] = useState(8099);
  const [results, setResults] = useState<Record<string, Json>>({});

  const load = useCallback(async () => { if (sel) setSt(await api.lab(sel.id)); }, [sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); setResults({}); }, [load]);
  const act = (fn: () => Promise<Json>, ok: string) => run(async () => { await fn(); await load(); return { tone: "ok", text: ok }; });
  const running = !!st?.running;

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Exploit Research Lab</h1>
      <p className="text-mute max-w-prose">A small, deliberately vulnerable web app with a patched twin, for learning and safe demonstrations. It listens on <b>127.0.0.1 only</b>, uses fake data, cannot run commands and cannot reach the network. Every proof of concept is a single benign request, shown for the vulnerable and the patched version side by side.</p>
      <WorkspaceBar ws={ws} />
      {view}
      {sel && st && (
        <>
          <section className="panel p-3 flex flex-wrap items-center gap-3">
            <Tag tone={running ? "green" : "mute"}>{running ? `running at ${st.url}` : "stopped"}</Tag>
            {!running && <label className="flex items-center gap-2">Port <input type="number" className="input w-24" min={1024} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} /></label>}
            {!running ? <button className="btn-primary" onClick={() => act(() => api.labStart(sel.id, port), "Lab started.")}>Start lab</button>
              : <><button className="btn" onClick={() => act(() => api.labReset(sel.id), "Lab data reset.")}>Reset lab data</button>
                <button className="btn" onClick={() => act(() => api.labStop(sel.id), "Lab stopped.")}>Stop lab</button></>}
            {running && <span className="text-mute text-xs">Scan it from Vulnerabilities: register 127.0.0.1 under Scope, then try {st.url}/vuln/xss?name=guest with the input check (API on the same machine as the lab).</span>}
          </section>
          <div className="grid lg:grid-cols-2 gap-3 items-start">
            {(st.catalog as Json[]).map((c) => {
              const r = results[c.id];
              return (
                <section key={c.id} className="panel">
                  <h2 className="panel-title flex items-center gap-2">{c.title} <Tag>{c.cwe}</Tag><Tag>{c.owasp}</Tag></h2>
                  <div className="p-3 space-y-1.5">
                    <p><b className="text-milbright">What.</b> {c.what}</p>
                    <p><b className="text-milbright">Impact.</b> {c.impact}</p>
                    <p><b className="text-milbright">Fix.</b> {c.fix}</p>
                    <p className="text-mute text-xs break-all">PoC: {c.poc}. {c.poc_note}</p>
                    <button className="btn" disabled={!running} onClick={() => run(async () => { const res = await api.labRun(sel.id, c.id); setResults((m) => ({ ...m, [c.id]: res })); })}>Run proof of concept</button>
                    {r && (
                      <div className="grid grid-cols-2 gap-2 pt-1">
                        {(["vulnerable", "patched"] as const).map((m) => (
                          <div key={m} className="border border-line p-2">
                            <div className="flex items-center gap-2 mb-1"><b>{m}</b><Tag tone={r[m].exploited ? "red" : "green"}>{r[m].exploited ? "exploited" : "blocked"}</Tag><span className="text-mute text-xs">HTTP {r[m].status}</span></div>
                            <pre className="whitespace-pre-wrap break-all text-xs max-h-32 overflow-auto">{r[m].evidence}</pre>
                          </div>))}
                        <div className="col-span-2 text-xs text-mute">Verdict: {r.verdict === "as_expected" ? "the weakness is demonstrated and the fix blocks it" : "UNEXPECTED: check the lab"}</div>
                      </div>)}
                  </div>
                </section>);
            })}
          </div>
        </>)}
    </div>
  );
}
