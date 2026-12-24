import { FormEvent, useEffect, useState } from "react";
import { api } from "../api";

export default function Login({ onDone }: { onDone: () => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [registrationOpen, setRegistrationOpen] = useState(false);
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  // First run: no operator exists yet, so go straight to account creation.
  useEffect(() => {
    api.authStatus().then((s) => { setRegistrationOpen(s.registration_open); }).catch(() => {});
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      if (mode === "register") await api.register(u, p);
      await api.login(u, p);
      onDone();
    } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  };

  return (
    <div className="h-full grid place-items-center p-4">
      <form onSubmit={submit} className="panel w-full max-w-sm">
        <div className="px-5 pt-5">
          <div className="text-milbright text-xl font-bold tracking-widest">BLACKSITE</div>
          <p className="text-mute mt-1">Authorised security assessment platform. Every action is logged.</p>
        </div>
        <div className="p-5 space-y-3">
          <label className="block">Username<input className="input mt-1" value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" required /></label>
          <label className="block">Password<input className="input mt-1" type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete={mode === "login" ? "current-password" : "new-password"} minLength={mode === "register" ? 10 : undefined} required />
            {mode === "register" && <span className="text-mute text-xs">10–72 characters.</span>}</label>
          {err && <div role="alert" className="text-amber">{err}</div>}
          <button className="btn-primary w-full" disabled={busy}>{mode === "login" ? "Sign in" : "Create operator and sign in"}</button>
          {registrationOpen ? (
            <button type="button" className="text-mute underline" onClick={() => { setErr(""); setMode(mode === "login" ? "register" : "login"); }}>
              {mode === "login" ? "Create an operator account" : "I already have an account"}
            </button>
          ) : (
            <p className="text-mute text-xs">Account creation is closed. Ask an existing operator to add you.</p>
          )}
        </div>
      </form>
    </div>
  );
}
