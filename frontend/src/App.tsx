import { useEffect, useState } from "react";
import { api, isLoggedIn, logout } from "./api";
import Login from "./pages/Login";
import CommandCenter from "./pages/CommandCenter";
import Workspaces from "./pages/Workspaces";
import Scope from "./pages/Scope";
import Audit from "./pages/Audit";
import Intel from "./pages/Intel";
import Recon from "./pages/Recon";
import Vulns from "./pages/Vulns";
import Lab from "./pages/Lab";
import AttackPaths from "./pages/AttackPaths";
import Reports from "./pages/Reports";

type Page = "command" | "workspaces" | "scope" | "intel" | "recon" | "vulns" | "lab" | "paths" | "reports" | "audit";
const NAV: { id: Page; label: string }[] = [
  { id: "command", label: "Command Center" },
  { id: "workspaces", label: "Workspaces" },
  { id: "scope", label: "Scope" },
  { id: "intel", label: "Intelligence" },
  { id: "recon", label: "Recon" },
  { id: "vulns", label: "Vulnerabilities" },
  { id: "lab", label: "Exploit Lab" },
  { id: "paths", label: "Attack Paths" },
  { id: "reports", label: "Reports" },
  { id: "audit", label: "Audit Log" },
];

export default function App() {
  const [authed, setAuthed] = useState(isLoggedIn());
  const [page, setPage] = useState<Page>("command");
  const [stopped, setStopped] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (authed) api.dashboard().then((d) => setStopped(d.emergency_stop)).catch(() => {}); }, [authed]);
  if (!authed) return <Login onDone={() => setAuthed(true)} />;

  const toggleStop = async () => {
    if (stopped && !window.confirm("Release the emergency stop and allow operations to resume?")) return;
    setBusy(true);
    try { setStopped((await api.stop(!stopped)).active); } catch { /* 401 handled in api.ts */ } finally { setBusy(false); }
  };

  const actions = (
    <>
      <button onClick={toggleStop} disabled={busy} aria-pressed={stopped}
        className={`px-3 py-2 font-bold rounded-sm border ${stopped ? "bg-crit text-ink border-crit" : "border-crit text-crit hover:bg-crit/10"}`}>
        {stopped ? "STOPPED — release" : "Emergency stop"}
      </button>
      <button className="btn" onClick={() => { logout(); setAuthed(false); }}>Sign out</button>
    </>
  );

  return (
    <div className="flex h-full flex-col md:flex-row">
      <aside className="md:w-60 shrink-0 border-b md:border-b-0 md:border-r border-line bg-panel flex flex-col">
        <div className="px-4 py-3 md:py-4 border-b border-line flex items-center justify-between gap-2">
          <div>
            <div className="text-milbright font-bold tracking-widest">BLACKSITE</div>
            <div className="text-mute text-xs hidden md:block">v0.2</div>
          </div>
          <div className="flex gap-2 md:hidden">{actions}</div>
        </div>
        <nav className="flex md:flex-col md:flex-1 overflow-x-auto" aria-label="Main">
          {NAV.map((n) => (
            <button key={n.id} onClick={() => setPage(n.id)} aria-current={page === n.id ? "page" : undefined}
              className={`text-left px-4 py-2.5 whitespace-nowrap border-b-2 md:border-b-0 md:border-l-2 ${page === n.id ? "border-milbright bg-raised text-milbright" : "border-transparent hover:bg-raised"}`}>
              {n.label}
            </button>
          ))}
        </nav>
        <div className="hidden md:flex flex-col gap-2 p-3 border-t border-line">{actions}</div>
      </aside>
      <main className="flex-1 overflow-y-auto">
        {stopped && <div role="alert" className="bg-crit/15 border-b border-crit text-crit px-4 py-2">Emergency stop is engaged. All operations are halted until it is released.</div>}
        <div className="p-4 md:p-6 max-w-7xl">
          {page === "command" && <CommandCenter />}
          {page === "workspaces" && <Workspaces />}
          {page === "scope" && <Scope />}
          {page === "intel" && <Intel />}
          {page === "recon" && <Recon />}
          {page === "vulns" && <Vulns />}
          {page === "lab" && <Lab />}
          {page === "paths" && <AttackPaths />}
          {page === "reports" && <Reports />}
          {page === "audit" && <Audit />}
        </div>
      </main>
    </div>
  );
}
