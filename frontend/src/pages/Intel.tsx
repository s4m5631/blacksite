import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Json } from "../api";
import { ScanResult, Tag, WorkspaceBar, useScanRunner } from "../components";
import { useWorkspaces } from "../ui";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="panel"><h3 className="panel-title">{title}</h3><div className="p-3 space-y-1">{children}</div></section>;
}

export default function Intel() {
  const ws = useWorkspaces();
  const { sel } = ws;
  const [domain, setDomain] = useState("");
  const [ct, setCt] = useState(true);
  const [http, setHttp] = useState(true);
  const [reports, setReports] = useState<Json[]>([]);
  const [open, setOpen] = useState<Json | null>(null);

  const load = useCallback(async () => {
    if (!sel) return setReports([]);
    const r = await api.intelList(sel.id);
    setReports(r);
    if (r.length) setOpen((await api.intel(sel.id, r[0].id)).data); else setOpen(null);
  }, [sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load().catch(() => {}); }, [load]);
  const run = useScanRunner(sel, () => { load().catch(() => {}); });

  const submit = (e: FormEvent) => { e.preventDefault(); run.start("intel", domain, { ct, http }); };
  const d = open;
  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold">Digital Intelligence</h1>
      <p className="text-mute max-w-prose">Public information about a domain you are authorised to assess: DNS records, email-security posture, certificate-transparency names, technology and TLS. The domain must be registered under Scope.</p>
      <WorkspaceBar ws={ws} />
      {sel && !sel.is_sample && (
        <form onSubmit={submit} className="panel p-3 flex flex-wrap items-center gap-3">
          <input className="input w-64" placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} required aria-label="Domain" />
          <label className="flex items-center gap-1"><input type="checkbox" checked={ct} onChange={(e) => setCt(e.target.checked)} /> certificate transparency</label>
          <label className="flex items-center gap-1"><input type="checkbox" checked={http} onChange={(e) => setHttp(e.target.checked)} /> technology + TLS</label>
          <button className="btn-primary" disabled={run.busy}>{sel.simulation_mode ? "Preview scan (simulation)" : "Run intelligence scan"}</button>
        </form>)}
      <ScanResult run={run} />
      {d ? (
        <div className="grid lg:grid-cols-2 gap-3 items-start">
          <div className="lg:col-span-2 flex items-center gap-2"><h2 className="font-bold">{d.domain}</h2>{d.sample && <Tag tone="amber">SAMPLE DATA</Tag>}
            {reports.length > 1 && <span className="text-mute">(latest of {reports.length} reports)</span>}</div>
          <Section title="DNS records">
            {Object.entries((d.dns ?? {}) as Record<string, string[]>).filter(([, v]) => v.length).map(([k, v]) => (
              <div key={k} className="flex gap-3"><span className="w-12 text-milbright">{k}</span><span className="text-mute break-all">{v.join("  ·  ")}</span></div>))}
          </Section>
          <Section title="Email security">
            <div>SPF: <span className="text-mute break-all">{d.email_security?.spf ?? "none"}</span></div>
            <div>DMARC: <span className="text-mute break-all">{d.email_security?.dmarc ?? "none"}</span></div>
            <p className="text-xs text-mute">Weaknesses appear as findings under Vulnerabilities.</p>
          </Section>
          <Section title={`Certificate transparency ${d.ct?.status === "ok" ? `(${d.ct.names.length} names)` : ""}`}>
            {d.ct?.status === "ok" ? (<><div className="text-mute break-all">{d.ct.names.join(", ")}</div>
              <div className="text-xs text-mute">{d.ct.certificates} certificates · top issuer: {d.ct.top_issuers?.[0]?.issuer}</div></>)
              : <div className="text-amber">{d.ct?.error ?? "not queried"}</div>}
          </Section>
          <Section title="Infrastructure">
            {(d.infrastructure ?? []).map((i: Json) => <div key={i.address}>{i.address} <span className="text-mute">{i.reverse_dns ? `(${i.reverse_dns})` : ""}</span></div>)}
            {!(d.infrastructure ?? []).length && <span className="text-mute">no addresses</span>}
          </Section>
          <Section title="Technology">
            {(d.technology?.technologies ?? []).map((t: Json) => <div key={t.name}>{t.name} <span className="text-milbright">{t.version ?? ""}</span> <span className="text-mute text-xs">{t.evidence}</span></div>)}
            {!(d.technology?.technologies ?? []).length && <span className="text-mute">{(d.notes ?? [])[0] ?? "nothing identified"}</span>}
          </Section>
          <Section title="TLS">
            {d.tls?.certificate ? (<>
              <div className="break-all">{d.tls.certificate.subject}</div>
              <div className="text-mute">issuer {d.tls.certificate.issuer}</div>
              <div className="text-mute">valid until {d.tls.certificate.not_after.slice(0, 10)} · {d.tls.certificate.key} · {d.tls.protocol}</div>
              <div className="text-mute text-xs">{Object.entries(d.tls.versions as Record<string, string>).map(([k, v]) => `${k}: ${v}`).join(" · ")}</div></>)
              : <span className="text-mute">{d.tls?.error ?? "not collected"}</span>}
          </Section>
        </div>) : sel && <p className="text-mute">No intelligence report yet for this workspace.</p>}
    </div>
  );
}
