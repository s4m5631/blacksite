import { lazy, Suspense, useEffect, useRef, useState, type ReactNode } from "react";
import { api, Json, Scan, Workspace } from "./api";
import { SEV_COLOR } from "./colors";
import { useWorkspaces } from "./ui";

export { SEV_COLOR };

export function SevBadge({ sev }: { sev: string }) {
  return <span className="px-1.5 py-0.5 rounded-sm text-xs font-bold text-ink" style={{ background: SEV_COLOR[sev] ?? "#7b857b" }}>{sev}</span>;
}

export function Tag({ children, tone = "mute" }: { children: ReactNode; tone?: "mute" | "amber" | "green" | "red" }) {
  const c = { mute: "text-mute border-line", amber: "text-amber border-amber", green: "text-milbright border-mil", red: "text-crit border-crit" }[tone];
  return <span className={`px-1.5 py-0.5 border rounded-sm text-xs ${c}`}>{children}</span>;
}

/** Workspace picker shared by every module page; shows sample/simulation state so it is never ambiguous. */
export function WorkspaceBar({ ws }: { ws: ReturnType<typeof useWorkspaces> }) {
  const { list, sel, select, loaded } = ws;
  if (loaded && list.length === 0) return <p className="text-mute">Create a workspace first (Workspaces page), or load the sample data there.</p>;
  return (
    <div className="flex flex-wrap items-center gap-3">
      <label className="flex items-center gap-2">Workspace
        <select className="input w-auto" aria-label="Workspace" value={sel?.id ?? ""} onChange={(e) => select(Number(e.target.value))}>
          {list.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
        </select></label>
      {sel?.is_sample && <Tag tone="amber">SAMPLE DATA: demonstration only, scans disabled</Tag>}
      {sel && !sel.is_sample && (sel.simulation_mode ? <Tag tone="amber">simulation mode ON: scans send nothing</Tag> : <Tag tone="red">simulation OFF: scans send real traffic</Tag>)}
    </div>
  );
}

/** Starts a scan, polls it until it finishes, and shows the outcome (including the plan in simulation mode). */
export function useScanRunner(ws: Workspace | null, onFinished?: () => void) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  const stop = () => window.clearTimeout(timer.current);
  useEffect(() => { setScan(null); setError(""); return stop; }, [ws?.id]);

  const poll = (wsId: number, id: number) => {
    timer.current = window.setTimeout(async () => {
      try {
        const s = await api.scan(wsId, id);
        setScan(s);
        if (s.status === "queued" || s.status === "running") poll(wsId, id);
        else { setBusy(false); onFinished?.(); }
      } catch (e) { setError((e as Error).message); setBusy(false); }
    }, 1000);
  };
  const start = async (kind: string, target: string, params: Json = {}) => {
    if (!ws) return;
    setError(""); setScan(null); setBusy(true);
    try {
      const s = await api.startScan(ws.id, kind, target, params);
      setScan(s);
      if (s.status === "queued" || s.status === "running") poll(ws.id, s.id); else { setBusy(false); onFinished?.(); }
    } catch (e) { setError((e as Error).message); setBusy(false); }
  };
  const cancel = async () => { if (ws && scan) { try { await api.cancelScan(ws.id, scan.id); } catch (e) { setError((e as Error).message); } } };
  return { scan, error, busy, start, cancel };
}

const STATUS_TONE: Record<string, "mute" | "amber" | "green" | "red"> = { completed: "green", running: "amber", queued: "amber", simulated: "amber", stopped: "amber", failed: "red" };

export function ScanResult({ run, name }: { run: ReturnType<typeof useScanRunner>; name?: string }) {
  const { scan, error, busy, cancel } = run;
  if (error) return <div role="alert" className="text-amber">{error}</div>;
  if (!scan) return null;
  const s = scan.summary ?? {};
  return (
    <div className="panel" role="status" aria-live="polite" aria-label={name}>
      <div className="panel-title flex items-center gap-2">
        Scan #{scan.id} · {scan.kind} · <Tag tone={STATUS_TONE[scan.status] ?? "mute"}>{scan.status}</Tag>
        {busy && <button className="btn ml-auto" onClick={cancel}>Stop scan</button>}
      </div>
      <div className="p-3 space-y-1">
        {scan.error && <div className="text-amber">{scan.error}</div>}
        {scan.status === "simulated" && (<>
          <p className="text-amber">{s.note}</p>
          <ul className="list-disc pl-5 text-mute">{(s.plan as string[] | undefined)?.map((p) => <li key={p}>{p}</li>)}</ul>
        </>)}
        {scan.status !== "simulated" && Object.keys(s).length > 0 && (
          <dl className="grid grid-cols-2 md:grid-cols-4 gap-x-4 gap-y-1">
            {Object.entries(s).filter(([k, v]) => k !== "notes" && typeof v !== "object").map(([k, v]) => (
              <div key={k}><dt className="text-mute text-xs">{k.replace(/_/g, " ")}</dt><dd>{String(v)}</dd></div>))}
          </dl>)}
        {(s.notes as string[] | undefined)?.map((n) => <p key={n} className="text-mute text-xs">Note: {n}</p>)}
      </div>
    </div>
  );
}

/** PNG/evidence image fetched with the login token (an <img src> cannot send the Authorization header). */
export function AuthImage({ path, alt }: { path: string; alt: string }) {
  const [url, setUrl] = useState("");
  useEffect(() => {
    let u = "";
    api.blob(path).then((b) => { u = URL.createObjectURL(b); setUrl(u); }).catch(() => setUrl(""));
    return () => { if (u) URL.revokeObjectURL(u); };
  }, [path]);
  return url ? <img src={url} alt={alt} className="max-w-full border border-line" /> : <span className="text-mute">loading image…</span>;
}


const GraphImpl = lazy(() => import("./Graph"));
/** Cytoscape is large, so the graph code is only downloaded when a page that draws one is opened. */
export function Graph(props: Parameters<typeof GraphImpl>[0]) {
  return <Suspense fallback={<div className="panel p-3 text-mute">Loading graph…</div>}><GraphImpl {...props} /></Suspense>;
}
