"""Reporting engine: builds a professional PDF (ReportLab) from the stored assessment data.

The report only states what is in the database: scans that ran, assets and findings that were stored, evidence that was
collected. Sample-data workspaces are watermarked as such on the cover and in the footer.
"""
import hashlib
import io
from collections import Counter
from datetime import timezone
# escape() only escapes text for ReportLab markup; no XML is ever parsed here
from xml.sax.saxutils import escape  # nosec B406

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import attackpaths
from .models import Asset, Evidence, Finding, Report, Scan, Service, Target, User, Workspace, utcnow
from .rules import SEVERITY_ORDER

SEV_COLOR = {"critical": "#8b0000", "high": "#c0392b", "medium": "#d98e04", "low": "#2e7d32", "info": "#546e7a"}
GREEN, DARK = colors.HexColor("#3f5a2e"), colors.HexColor("#14180f")
VERSION = "0.3.0"


def _t(text) -> str:
    """Escape for ReportLab markup and fold to Latin-1 (the built-in fonts' range)."""
    return escape(str(text)).encode("latin-1", "replace").decode("latin-1")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontSize=26, textColor=DARK, spaceAfter=6),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, textColor=GREEN, spaceBefore=10, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=11.5, textColor=DARK, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12.5),
        "small": ParagraphStyle("s", parent=ss["BodyText"], fontSize=7.5, leading=10, textColor=colors.HexColor("#555555")),
        "mono": ParagraphStyle("m", parent=ss["Code"], fontName="Courier", fontSize=7, leading=8.6, backColor=colors.HexColor("#f2f4f0"),
                               borderPadding=3, spaceBefore=2, spaceAfter=4),
        "cell": ParagraphStyle("c", parent=ss["BodyText"], fontSize=8, leading=10),
        "center": ParagraphStyle("ct", parent=ss["BodyText"], alignment=TA_CENTER, fontSize=10),
        "banner": ParagraphStyle("bn", parent=ss["BodyText"], fontSize=10, textColor=colors.white, backColor=colors.HexColor("#b26a00"),
                                 borderPadding=6, alignment=TA_CENTER, spaceAfter=10),
    }


def _table(rows, widths, header=True, zebra=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    style = [("FONT", (0, 0), (-1, -1), "Helvetica", 8), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8cfc3")), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), GREEN), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8)]
    if zebra:
        style += [("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, colors.HexColor("#f6f8f4")])]
    t.setStyle(TableStyle(style))
    return t


def overall_rating(counts: Counter) -> str:
    for sev in ("critical", "high", "medium", "low"):
        if counts.get(sev):
            return sev.capitalize()
    return "Informational" if counts.get("info") else "No findings"


def gather(db: Session, ws: Workspace) -> dict:
    findings = list(db.scalars(select(Finding).where(Finding.workspace_id == ws.id)))
    open_f = [f for f in findings if f.status in ("open", "accepted")]
    open_f.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), -f.risk_score, f.id))
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == ws.id).order_by(Asset.value)))
    services = {}
    for sv in db.scalars(select(Service).where(Service.asset_id.in_([a.id for a in assets] or [0])).order_by(Service.port)):
        services.setdefault(sv.asset_id, []).append(sv)
    scans = list(db.scalars(select(Scan).where(Scan.workspace_id == ws.id).order_by(Scan.id)))
    return {"findings": open_f, "resolved": [f for f in findings if f.status in ("fixed", "false_positive")], "assets": assets,
            "services": services, "scans": scans, "targets": list(db.scalars(select(Target).where(Target.workspace_id == ws.id))),
            "paths": attackpaths.analyse(db, ws.id, limit=5)["paths"],
            "previous": list(db.scalars(select(Report).where(Report.workspace_id == ws.id).order_by(Report.id)))}


def build_report(db: Session, ws: Workspace, user: User, title: str) -> Report:
    d = gather(db, ws)
    sample = ws.is_sample or any(f.source == "sample" for f in d["findings"]) or any(a.source == "sample" for a in d["assets"])
    counts = Counter(f.severity for f in d["findings"])
    rating = overall_rating(counts)
    st, story = _styles(), []
    now = utcnow()

    # ------------------------------------------------------------------ cover
    story += [Spacer(1, 40 * mm), Paragraph("BLACKSITE", st["small"]), Paragraph(_t(title), st["title"]),
              Paragraph(f"Security assessment report: {_t(ws.name)}", st["h2"]), Spacer(1, 6 * mm)]
    if sample:
        story.append(Paragraph("SAMPLE DATA: this report was generated from bundled demonstration data, not from a real assessment.", st["banner"]))
    story.append(_table([["Workspace", _t(ws.name)], ["Prepared by", _t(user.username)], ["Generated", now.strftime("%Y-%m-%d %H:%M UTC")],
                         ["Overall risk rating", rating], ["Tool", f"BLACKSITE v{VERSION}"]], [45 * mm, 110 * mm], header=False, zebra=False))
    story += [Spacer(1, 8 * mm), Paragraph("Confidential. Contains security findings about the systems listed in the scope section. "
                                           "Handle accordingly and share only with authorised recipients.", st["small"]), PageBreak()]

    # ------------------------------------------------------------------ executive summary
    live_scans = [s for s in d["scans"] if not s.simulated and s.status in ("completed", "stopped")]
    story += [Paragraph("1. Executive summary", st["h1"])]
    if d["findings"]:
        worst = counts.most_common()
        story.append(Paragraph(
            f"This assessment of <b>{_t(ws.name)}</b> recorded <b>{len(d['findings'])}</b> open finding(s) across <b>{len(d['assets'])}</b> asset(s). "
            f"The overall risk rating is <b>{rating}</b>: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts.get(s)) + ". "
            f"{sum(1 for f in d['findings'] if f.verified)} finding(s) were directly verified with stored evidence; the rest are inferred and carry a lower confidence score.", st["body"]))
    else:
        story.append(Paragraph(f"No open findings are recorded for <b>{_t(ws.name)}</b>. This does not prove the absence of weaknesses: only the checks "
                               "that were run are reflected here (see Scope and methodology).", st["body"]))
    sev_rows = [["Severity", "Open findings"]] + [[s.capitalize(), counts.get(s, 0)] for s in SEVERITY_ORDER]
    story += [Spacer(1, 3 * mm), _table(sev_rows, [40 * mm, 30 * mm])]
    top = sorted(d["findings"], key=lambda f: -f.risk_score)[:5]
    if top:
        story += [Paragraph("Top risks", st["h2"]), _table([["Finding", "Severity", "Confidence", "Risk (0-10)"]] +
                  [[Paragraph(_t(f.title), st["cell"]), f.severity, f"{f.confidence}%", f.risk_score] for f in top], [85 * mm, 25 * mm, 25 * mm, 25 * mm])]
        story.append(Paragraph("Recommended priorities", st["h2"]))
        seen = set()
        for f in top:
            if f.rule_id not in seen:
                seen.add(f.rule_id)
                story.append(Paragraph(f"&bull; <b>{_t(f.title)}</b>: {_t(f.remediation)}", st["body"]))
    if d["paths"]:
        p = d["paths"][0]
        story.append(Paragraph("Attack paths", st["h2"]))
        story.append(Paragraph(f"The highest-risk path found leads to <b>{_t(p['target_label'])}</b> (risk {p['risk']}/10, {p['status']}). "
                               f"{len(d['paths'])} path(s) are listed in section 5.", st["body"]))
    story.append(PageBreak())

    # ------------------------------------------------------------------ scope & methodology & history
    story.append(Paragraph("2. Scope and methodology", st["h1"]))
    story.append(Paragraph(f"Safety controls for this workspace: simulation mode <b>{'on' if ws.simulation_mode else 'off'}</b>, maximum "
                           f"<b>{ws.max_rps}</b> requests/second, timeout <b>{ws.timeout_seconds}</b> s. Every operation was checked against the registered scope "
                           "and the emergency stop, and logged in a tamper-evident audit log.", st["body"]))
    if d["targets"]:
        story += [Paragraph("Authorised targets", st["h2"]), _table([["Type", "Target", "Authorisation basis"]] +
                  [[t.kind, _t(t.value), Paragraph(_t(t.authorization_note), st["cell"])] for t in d["targets"]], [20 * mm, 55 * mm, 90 * mm])]
    story.append(Paragraph("Assessment history", st["h2"]))
    if d["scans"]:
        story.append(_table([["#", "Kind", "Target", "Status", "Finished", "Requests"]] +
                  [[s.id, s.kind, Paragraph(_t(s.target), st["cell"]), s.status + (" (sim)" if s.simulated else ""),
                    s.finished_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M") if s.finished_at else "-", (s.summary or {}).get("requests", "-")]
                   for s in d["scans"]], [10 * mm, 18 * mm, 70 * mm, 28 * mm, 30 * mm, 18 * mm]))
    else:
        story.append(Paragraph("No scans have been run in this workspace.", st["body"]))
    sims = [s for s in d["scans"] if s.simulated]
    if sims:
        story.append(Paragraph(f"{len(sims)} scan(s) ran in simulation mode: they describe planned actions only and contributed no data.", st["small"]))
    story.append(PageBreak())

    # ------------------------------------------------------------------ assets
    story.append(Paragraph("3. Assets and services", st["h1"]))
    if d["assets"]:
        rows = [["Asset", "Category", "Crit.", "Services"]]
        for a in d["assets"]:
            svcs = ", ".join(f"{s.port}/{s.name}" for s in d["services"].get(a.id, [])) or "-"
            rows.append([Paragraph(_t(a.value + (f" ({a.hostname})" if a.hostname and a.hostname != a.value else "")), st["cell"]), a.category, a.criticality, Paragraph(_t(svcs), st["cell"])])
        story.append(_table(rows, [65 * mm, 30 * mm, 12 * mm, 58 * mm]))
    else:
        story.append(Paragraph("No assets recorded.", st["body"]))
    story.append(PageBreak())

    # ------------------------------------------------------------------ findings
    story.append(Paragraph("4. Technical findings", st["h1"]))
    story.append(Paragraph("Severity reflects potential impact. Confidence (0-100%) is how sure the tool is that the finding is a true positive. "
                           "<b>Verified</b> means the weakness itself was directly observed and the evidence is attached; unverified findings are inferred. "
                           "Risk = severity weight x confidence.", st["small"]))
    amap = {a.id: a for a in d["assets"]}
    for n, f in enumerate(d["findings"], 1):
        a = amap.get(f.asset_id)
        head = Table([[Paragraph(f"<b>F-{n:02d}</b> {_t(f.title)}", st["body"]),
                       Paragraph(f"<font color='white'><b>{f.severity.upper()}</b></font>", st["center"])]], colWidths=[135 * mm, 30 * mm])
        head.setStyle(TableStyle([("BACKGROUND", (1, 0), (1, 0), colors.HexColor(SEV_COLOR[f.severity])), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                  ("LINEBELOW", (0, 0), (-1, 0), 0.6, GREEN)]))
        meta = (f"Asset: {a.value if a else '-'} | Location: {f.location or '-'} | Confidence: {f.confidence}% | Risk: {f.risk_score}/10 | "
                f"{'Verified' if f.verified else 'Not verified'} | Status: {f.status}" + (" | SAMPLE DATA" if f.source == "sample" else ""))
        block = [head, Paragraph(_t(meta), st["small"]), Paragraph(_t(f.description).replace("\n", "<br/>"), st["body"]),
                 Paragraph(f"<b>Remediation.</b> {_t(f.remediation)}", st["body"])]
        evs = list(db.scalars(select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.id).limit(3)))
        for e in evs:
            block.append(Paragraph(f"<b>Evidence:</b> {_t(e.title)} <font size=7 color='#777777'>(sha256 {e.sha256[:12]}...)</font>", st["body"]))
            if e.kind == "screenshot" and e.data:
                try:
                    img = Image(io.BytesIO(e.data))
                    img._restrictSize(160 * mm, 90 * mm)
                    block.append(img)
                except Exception:   # a corrupt upload must not break the whole report
                    block.append(Paragraph("(screenshot could not be rendered)", st["small"]))
            elif e.content:
                block.append(Paragraph(_t(e.content[:1500]).replace("\n", "<br/>"), st["mono"]))
        story += [KeepTogether(block[:3]), *block[3:], Spacer(1, 4 * mm)]
    if not d["findings"]:
        story.append(Paragraph("No open findings.", st["body"]))
    if d["resolved"]:
        story.append(Paragraph(f"{len(d['resolved'])} finding(s) are marked fixed or false positive and are not listed.", st["small"]))
    story.append(PageBreak())

    # ------------------------------------------------------------------ attack paths
    story.append(Paragraph("5. Attack paths", st["h1"]))
    story.append(Paragraph("Paths are derived from stored findings, permissions and asset links. A path is <b>verified</b> only if every step was observed or "
                           "demonstrated; otherwise it is <b>potential</b>. Scoring is explained in the appendix.", st["small"]))
    for i, p in enumerate(d["paths"], 1):
        story.append(Paragraph(f"<b>Path {i}</b>: to {_t(p['target_label'])} | risk {p['risk']}/10 | {p['status']} | {p['length']} step(s)", st["h2"]))
        for step in p["steps"]:
            story.append(Paragraph(f"&bull; {_t(step['from'])} &rarr; <i>{_t(step['label'])}</i> &rarr; {_t(step['to'])} "
                                   f"<font size=7>[{step['status']}] basis: {_t(step['evidence'][0]['text'][:140])}</font>", st["body"]))
    if not d["paths"]:
        story.append(Paragraph("No attack paths could be derived from the recorded data.", st["body"]))

    # ------------------------------------------------------------------ appendix
    story += [PageBreak(), Paragraph("Appendix", st["h1"]), Paragraph("Rating and scoring", st["h2"]),
              Paragraph("Overall rating = the highest severity among open findings. Risk score (0-10) = severity weight (info 1, low 3, medium 5.5, high 8, critical 10) "
                        "x confidence. Attack-path risk = 10 x asset criticality/5 x the product of edge likelihoods (verified 1.0, potential 0.5; finding edges also "
                        "x confidence x severity factor).", st["body"]),
              Paragraph("Report history", st["h2"])]
    story.append(_table([["#", "Title", "Created", "SHA-256 (prefix)"]] + [[r.id, Paragraph(_t(r.title), st["cell"]), r.created_at.strftime("%Y-%m-%d %H:%M"), r.sha256[:16]] for r in d["previous"]],
                        [10 * mm, 80 * mm, 35 * mm, 40 * mm]) if d["previous"] else Paragraph("This is the first report generated for this workspace.", st["body"]))
    story.append(Paragraph("Limitations: the report reflects only the checks that were run and the data stored at generation time. Tool output can contain "
                           "false positives and false negatives; verify findings before acting.", st["small"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(18 * mm, 10 * mm, _t(f"BLACKSITE v{VERSION} | {ws.name}" + (" | SAMPLE DATA" if sample else "")))
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                      title=_t(title), author=_t(user.username), subject="BLACKSITE security assessment").build(story, onFirstPage=footer, onLaterPages=footer)
    pdf = buf.getvalue()
    report = Report(workspace_id=ws.id, title=title[:200], created_by=user.id, pdf=pdf, sha256=hashlib.sha256(pdf).hexdigest(), includes_sample=sample,
                    summary={"rating": rating, "findings": dict(counts), "assets": len(d["assets"]), "paths": len(d["paths"]),
                             "scans": len(d["scans"]), "live_scans": len(live_scans), "bytes": len(pdf)})
    db.add(report)
    db.commit()
    return report
