/** Thin typed wrapper around the BLACKSITE REST API. The JWT is kept in memory + sessionStorage. */
export type Workspace = { id: number; name: string; description: string; simulation_mode: boolean; max_rps: number; timeout_seconds: number; is_sample: boolean };
export type Target = { id: number; kind: string; value: string; authorization_note: string; confirmed_at: string };
export type Activity = { id: number; time: string; action: string; detail: string; outcome: string };
export type AuditRow = { id: number; created_at: string; action: string; detail: string; outcome: string; entry_hash: string };
export type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
export type Scan = { id: number; kind: string; target: string; params: Json; status: string; simulated: boolean; created_at: string;
  started_at: string | null; finished_at: string | null; summary: Json; error: string };
export type AssetRow = { id: number; kind: string; value: string; hostname: string; category: string; criticality: number; source: string;
  services: number; open_findings: number; worst_severity: string | null };
export type FindingRow = { id: number; asset_id: number | null; asset: string | null; rule_id: string; title: string; severity: string;
  confidence: number; risk_score: number; location: string; description: string; remediation: string; path_role: string;
  verified: boolean; status: string; source: string; first_seen: string; last_seen: string };
export type EvidenceRow = { id: number; kind: string; title: string; content: string; sha256: string; source: string; collected_at: string; has_image: boolean };
export type Dashboard = {
  version: string;
  workspaces: number;
  targets: { total: number; by_kind: Record<string, number> };
  assets: { total: number; by_category: Record<string, number>; services: number };
  findings: { open: number; by_severity: Record<string, number>; verified: number; risk_distribution: Record<string, number> };
  assessments: { id: number; name: string; is_sample: boolean; simulation_mode: boolean; assets: number; open_findings: number;
    last_scan: { kind: string; status: string; at: string } | null }[];
  recent_scans: { id: number; workspace_id: number; kind: string; target: string; status: string; simulated: boolean; at: string }[];
  audit: { outcomes: Record<string, number>; chain_intact: boolean };
  emergency_stop: boolean;
  recent_activity: Activity[];
  health: { database: boolean; schema_revision: string | null; scans_running: number; lab: boolean };
};

let token: string | null = sessionStorage.getItem("bs_token");
export const isLoggedIn = () => !!token;
export const logout = () => { token = null; sessionStorage.removeItem("bs_token"); };

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...init, headers: { ...(init.headers || {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) } });
  if (res.status === 401 && token) { logout(); location.reload(); }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const d = body.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : `Request failed (${res.status})`);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}
const json = (method: string, body: unknown): RequestInit => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

const w = (id: number, path: string) => `/api/workspaces/${id}${path}`;

/** Fetch a protected binary (PDF, image) with the login token and return it as a Blob. */
async function blob(path: string): Promise<Blob> {
  const res = await fetch(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new Error(`Download failed (${res.status})`);
  return res.blob();
}

export const api = {
  call,
  blob,
  async download(path: string, filename: string) {
    const url = URL.createObjectURL(await blob(path));
    const a = document.createElement("a");
    a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  },
  capabilities: () => call<{ nmap: { available: boolean; version: string | null; safe_scripts: string[] } }>("/api/capabilities"),
  loadSample: () => call<{ id: number; name: string }>("/api/sample/load", { method: "POST" }),
  startScan: (id: number, kind: string, target: string, params: Json = {}) => call<Scan>(w(id, "/scans"), json("POST", { kind, target, params })),
  scan: (id: number, scanId: number) => call<Scan>(w(id, `/scans/${scanId}`)),
  scans: (id: number) => call<Scan[]>(w(id, "/scans")),
  cancelScan: (id: number, scanId: number) => call<Json>(w(id, `/scans/${scanId}/cancel`), { method: "POST" }),
  assetsList: (id: number) => call<AssetRow[]>(w(id, "/assets")),
  asset: (id: number, aid: number) => call<Json>(w(id, `/assets/${aid}`)),
  patchAsset: (id: number, aid: number, body: Json) => call<Json>(w(id, `/assets/${aid}`), json("PATCH", body)),
  topology: (id: number) => call<{ nodes: Json[]; edges: Json[] }>(w(id, "/topology")),
  intelList: (id: number) => call<Json[]>(w(id, "/intel")),
  intel: (id: number, rid: number) => call<Json>(w(id, `/intel/${rid}`)),
  findings: (id: number, q = "") => call<FindingRow[]>(w(id, `/findings${q}`)),
  finding: (id: number, fid: number) => call<FindingRow & { evidence: EvidenceRow[] }>(w(id, `/findings/${fid}`)),
  setFindingStatus: (id: number, fid: number, status: string) => call<FindingRow>(w(id, `/findings/${fid}`), json("PATCH", { status })),
  addNote: (id: number, fid: number, title: string, content: string) => call<EvidenceRow>(w(id, `/findings/${fid}/evidence`), json("POST", { title, content })),
  addScreenshot: (id: number, fid: number, file: File, title: string) => {
    const f = new FormData(); f.append("file", file);
    return call<EvidenceRow>(w(id, `/findings/${fid}/screenshot?title=${encodeURIComponent(title)}`), { method: "POST", body: f });
  },
  lab: (id: number) => call<Json>(w(id, "/lab")),
  labStart: (id: number, port: number) => call<Json>(w(id, "/lab/start"), json("POST", { port })),
  labStop: (id: number) => call<Json>(w(id, "/lab/stop"), { method: "POST" }),
  labReset: (id: number) => call<Json>(w(id, "/lab/reset"), { method: "POST" }),
  labRun: (id: number, lab_id: string) => call<Json>(w(id, "/lab/run"), json("POST", { lab_id })),
  attackPaths: (id: number, minCrit = 1) => call<Json>(w(id, `/attack-paths?min_criticality=${minCrit}`)),
  identities: (id: number) => call<Json[]>(w(id, "/identities")),
  addIdentity: (id: number, body: Json) => call<Json>(w(id, "/identities"), json("POST", body)),
  delIdentity: (id: number, iid: number) => call<void>(w(id, `/identities/${iid}`), { method: "DELETE" }),
  addPermission: (id: number, iid: number, body: Json) => call<Json>(w(id, `/identities/${iid}/permissions`), json("POST", body)),
  links: (id: number) => call<Json[]>(w(id, "/links")),
  addLink: (id: number, body: Json) => call<Json>(w(id, "/links"), json("POST", body)),
  delLink: (id: number, lid: number) => call<void>(w(id, `/links/${lid}`), { method: "DELETE" }),
  reports: (id: number) => call<Json[]>(w(id, "/reports")),
  makeReport: (id: number, title: string) => call<Json>(w(id, "/reports"), json("POST", { title })),
  async login(username: string, password: string) {
    const r = await call<{ access_token: string }>("/api/auth/login", { method: "POST", body: new URLSearchParams({ username, password }) });
    token = r.access_token; sessionStorage.setItem("bs_token", token);
  },
  authStatus: () => call<{ registration_open: boolean }>("/api/auth/status"),
  register: (username: string, password: string) => call("/api/auth/register", json("POST", { username, password })),
  dashboard: () => call<Dashboard>("/api/dashboard"),
  workspaces: () => call<Workspace[]>("/api/workspaces"),
  createWorkspace: (name: string, description: string) => call<Workspace>("/api/workspaces", json("POST", { name, description })),
  updateWorkspace: (id: number, patch: Partial<Workspace>) => call<Workspace>(`/api/workspaces/${id}`, json("PATCH", patch)),
  targets: (id: number) => call<Target[]>(`/api/workspaces/${id}/targets`),
  addTarget: (id: number, value: string, authorization_note: string, confirm_authorised: boolean) =>
    call<Target>(`/api/workspaces/${id}/targets`, json("POST", { value, authorization_note, confirm_authorised })),
  removeTarget: (id: number, tid: number) => call<void>(`/api/workspaces/${id}/targets/${tid}`, { method: "DELETE" }),
  scopeCheck: (id: number, candidate: string) => call<{ allowed: boolean; reason: string }>(`/api/workspaces/${id}/scope-check`, json("POST", { candidate })),
  audit: (id: number) => call<AuditRow[]>(`/api/workspaces/${id}/audit`),
  stop: (engage: boolean) => call<{ active: boolean }>(`/api/emergency-stop/${engage ? "engage" : "release"}`, { method: "POST" }),
};
