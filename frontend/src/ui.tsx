import { useCallback, useEffect, useState } from "react";
import { api, Workspace } from "./api";

export type Msg = { tone: "ok" | "warn" | "bad"; text: string };
const TONE = { ok: "text-milbright", warn: "text-amber", bad: "text-crit" };

/** One-line status area (announced to screen readers). */
export function useMessage() {
  const [msg, setMsg] = useState<Msg | null>(null);
  const run = async (fn: () => Promise<Msg | void>) => {
    setMsg(null);
    try { const m = await fn(); if (m) setMsg(m); } catch (e) { setMsg({ tone: "warn", text: (e as Error).message }); }
  };
  const view = <div role="status" aria-live="polite" className={`min-h-5 ${msg ? TONE[msg.tone] : ""}`}>{msg?.text}</div>;
  return { run, setMsg, view };
}

/** Workspace list plus the currently selected one; the selection is shared between pages. */
export function useWorkspaces() {
  const [list, setList] = useState<Workspace[]>([]);
  const [selId, setSelId] = useState<number | null>(Number(sessionStorage.getItem("bs_ws")) || null);
  const [loaded, setLoaded] = useState(false);

  const remember = (id: number | null) => { if (id) sessionStorage.setItem("bs_ws", String(id)); return id; };
  const reload = useCallback(async (keep?: number) => {
    const w = await api.workspaces();
    setList(w);
    setSelId((cur) => remember(w.find((x) => x.id === (keep ?? cur))?.id ?? w[0]?.id ?? null));
    setLoaded(true);
  }, []);
  useEffect(() => { reload().catch(() => setLoaded(true)); }, [reload]);

  return { list, loaded, sel: list.find((x) => x.id === selId) ?? null, select: (id: number) => setSelId(remember(id)), reload };
}
