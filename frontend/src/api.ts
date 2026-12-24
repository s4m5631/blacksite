/** Thin typed wrapper around the BLACKSITE REST API. The JWT is kept in memory + sessionStorage. */
export type Workspace = { id: number; name: string; description: string; simulation_mode: boolean; max_rps: number; timeout_seconds: number };
export type Target = { id: number; kind: string; value: string; authorization_note: string; confirmed_at: string };
export type Activity = { id: number; time: string; action: string; detail: string; outcome: string };
export type AuditRow = { id: number; created_at: string; action: string; detail: string; outcome: string; entry_hash: string };
export type Dashboard = {
  workspaces: number;
  targets: { total: number; by_kind: Record<string, number> };
  audit: { outcomes: Record<string, number>; chain_intact: boolean };
  emergency_stop: boolean;
  recent_activity: Activity[];
  modules_pending: string[];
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

export const api = {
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
