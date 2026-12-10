from datetime import datetime, timezone
from html import escape
from io import BytesIO
import json
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.models import Target, Vulnerability


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def build_report_payload(target: Target, vulnerabilities: List[Vulnerability], include_false_positives: bool = False) -> Dict[str, Any]:
    filtered = [
        v for v in vulnerabilities
        if include_false_positives or v.status != "false_positive"
    ]
    sorted_vulns = sorted(
        filtered,
        key=lambda v: (SEVERITY_ORDER.get(v.severity, 99), -(v.cvss_score or 0.0)),
    )

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in sorted_vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    # Weighted risk score (0 - 100)
    raw_risk = (
        counts["Critical"] * 25
        + counts["High"] * 12
        + counts["Medium"] * 5
        + counts["Low"] * 2
    )
    overall_risk_score = min(100, raw_risk)
    posture_rating = (
        "Critical Risk" if counts["Critical"] > 0 or overall_risk_score >= 75
        else "High Risk" if counts["High"] > 0 or overall_risk_score >= 45
        else "Moderate Risk" if counts["Medium"] > 0 or overall_risk_score >= 15
        else "Low Risk"
    )

    exec_summary = (
        f"GRAY conducted an authorized, non-destructive security assessment of '{target.name}' "
        f"({target.target_value}). A total of {len(sorted_vulns)} active findings were identified: "
        f"{counts['Critical']} Critical, {counts['High']} High, {counts['Medium']} Medium, "
        f"{counts['Low']} Low, and {counts['Info']} Informational. Overall risk posture is rated {posture_rating} "
        f"({overall_risk_score}/100)."
    )

    return {
        "platform": "GRAY – Advanced Security Assessment Platform",
        "tagline": "See Beyond the Surface.",
        "assessment_date": datetime.now(timezone.utc).isoformat(),
        "target": {
            "id": target.id,
            "name": target.name,
            "target_value": target.target_value,
            "target_type": target.target_type,
            "authorization_confirmed": target.authorization_confirmed,
            "authorization_reference": target.authorization_reference,
            "authorized_by": target.authorized_by,
        },
        "executive_summary": exec_summary,
        "overall_risk_score": overall_risk_score,
        "posture_rating": posture_rating,
        "severity_counts": counts,
        "total_findings": len(sorted_vulns),
        "vulnerabilities": [
            {
                "id": v.id,
                "title": v.title,
                "module": v.module,
                "category": v.category,
                "owasp_category": v.owasp_category,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cvss_vector": v.cvss_vector,
                "cve_id": v.cve_id,
                "status": v.status,
                "description": v.description,
                "evidence": v.evidence,
                "impact": v.impact,
                "remediation": v.remediation,
                "references": v.references or [],
            }
            for v in sorted_vulns
        ],
    }


def render_report_json(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, indent=2)


def render_report_html(payload: Dict[str, Any]) -> str:
    t = payload["target"]
    counts = payload["severity_counts"]
    sev_colors = {
        "Critical": "#EF4444",
        "High": "#F97316",
        "Medium": "#EAB308",
        "Low": "#06B6D4",
        "Info": "#64748B",
    }

    rows_html = []
    for v in payload["vulnerabilities"]:
        color = sev_colors.get(v["severity"], "#64748B")
        refs_html = "".join(
            f'<li><a href="{escape(r)}" target="_blank" rel="noreferrer">{escape(r)}</a></li>'
            for r in v.get("references", [])
        )
        cve_badge = f'<span class="badge">{escape(v["cve_id"])}</span>' if v.get("cve_id") else ""
        rows_html.append(
            f"""
            <div class="finding">
              <div class="finding-header">
                <div>
                  <span class="sev" style="background:{color}22;color:{color};border:1px solid {color}55">{escape(v['severity'])}</span>
                  <span class="cvss">CVSS {v['cvss_score']}</span>
                  {cve_badge}
                  <span class="status">{escape(v['status'])}</span>
                </div>
                <h3>{escape(v['title'])}</h3>
                <div class="meta">{escape(v['category'])} &bull; {escape(v.get('owasp_category') or 'General')}</div>
              </div>
              <p><strong>Technical Description:</strong> {escape(v['description'])}</p>
              <p><strong>Evidence:</strong> <code>{escape(v['evidence'])}</code></p>
              <p><strong>Potential Impact:</strong> {escape(v['impact'])}</p>
              <p><strong>Remediation Steps:</strong> {escape(v['remediation'])}</p>
              {f'<p><strong>References:</strong></p><ul>{refs_html}</ul>' if refs_html else ''}
            </div>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>GRAY Security Report - {escape(t['name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #080B12; color: #E2E8F0; margin: 0; padding: 32px; line-height: 1.55; }}
  .container {{ max-width: 980px; margin: 0 auto; }}
  .header {{ border-bottom: 1px solid #1E293B; padding-bottom: 20px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }}
  .brand {{ font-size: 26px; font-weight: 800; letter-spacing: 0.12em; color: #FFFFFF; }}
  .tagline {{ color: #06B6D4; font-size: 13px; margin-top: 2px; }}
  .card {{ background: #0F1420; border: 1px solid #1E293B; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-top: 16px; }}
  .stat {{ background: #131A29; border: 1px solid #1E293B; border-radius: 8px; padding: 12px; text-align: center; }}
  .stat .num {{ font-size: 24px; font-weight: 700; }}
  .finding {{ background: #0F1420; border: 1px solid #1E293B; border-radius: 12px; padding: 18px; margin-bottom: 14px; }}
  .finding h3 {{ margin: 10px 0 4px; color: #F8FAFC; }}
  .meta {{ font-size: 12px; color: #94A3B8; margin-bottom: 10px; }}
  .sev {{ padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; text-transform: uppercase; }}
  .cvss, .badge, .status {{ background: #1E293B; color: #CBD5E1; padding: 2px 8px; border-radius: 6px; font-size: 12px; margin-left: 6px; }}
  code {{ background: #080B12; padding: 3px 6px; border-radius: 4px; font-family: monospace; font-size: 12px; color: #00E599; word-break: break-all; }}
  a {{ color: #06B6D4; }}
  @media print {{ body {{ background: #FFFFFF; color: #0F172A; }} .card, .finding, .stat {{ background: #F8FAFC; border-color: #CBD5E1; }} .finding h3, .brand {{ color: #0F172A; }} code {{ background: #E2E8F0; color: #0F172A; }} }}
</style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <div class="brand">GRAY</div>
        <div class="tagline">See Beyond the Surface. &bull; Security Assessment Report</div>
      </div>
      <div style="text-align:right;font-size:13px;color:#94A3B8;">
        <div><strong>Target:</strong> {escape(t['name'])} ({escape(t['target_value'])})</div>
        <div><strong>Assessment Date:</strong> {escape(payload['assessment_date'][:19].replace('T', ' '))} UTC</div>
        <div><strong>Auth Ref:</strong> {escape(t.get('authorization_reference') or 'Verified')}</div>
      </div>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Executive Summary</h2>
      <p>{escape(payload['executive_summary'])}</p>
      <div class="grid">
        <div class="stat"><div class="num" style="color:#EF4444">{counts['Critical']}</div><div>Critical</div></div>
        <div class="stat"><div class="num" style="color:#F97316">{counts['High']}</div><div>High</div></div>
        <div class="stat"><div class="num" style="color:#EAB308">{counts['Medium']}</div><div>Medium</div></div>
        <div class="stat"><div class="num" style="color:#06B6D4">{counts['Low']}</div><div>Low</div></div>
        <div class="stat"><div class="num" style="color:#00E599">{payload['overall_risk_score']}/100</div><div>Risk Score</div></div>
      </div>
    </div>

    <h2>Detailed Findings ({payload['total_findings']})</h2>
    {''.join(rows_html) if rows_html else '<div class="card">No active vulnerabilities recorded for this target.</div>'}
  </div>
</body>
</html>"""


def render_report_pdf(payload: Dict[str, Any]) -> bytes:
    """Render a clean executive & technical PDF report using ReportLab."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("GrayTitle", parent=styles["Title"], textColor=colors.HexColor("#7C3AED"), fontSize=20, spaceAfter=4)
    subtitle_style = ParagraphStyle("GraySub", parent=styles["Normal"], textColor=colors.HexColor("#475569"), fontSize=10, spaceAfter=14)
    h2_style = ParagraphStyle("GrayH2", parent=styles["Heading2"], textColor=colors.HexColor("#0F172A"), spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("GrayBody", parent=styles["Normal"], fontSize=9.5, leading=13, spaceAfter=4)

    t = payload["target"]
    counts = payload["severity_counts"]
    story: List[Any] = [
        Paragraph("GRAY — Security Assessment Report", title_style),
        Paragraph(
            f"See Beyond the Surface. | Target: <b>{escape(t['name'])}</b> ({escape(t['target_value'])}) | "
            f"Date: {escape(payload['assessment_date'][:19].replace('T', ' '))} UTC",
            subtitle_style,
        ),
        Paragraph("Executive Summary", h2_style),
        Paragraph(escape(payload["executive_summary"]), body_style),
        Spacer(1, 8),
    ]

    summary_table = Table(
        [
            ["Critical", "High", "Medium", "Low", "Info", "Risk Score"],
            [
                str(counts["Critical"]),
                str(counts["High"]),
                str(counts["Medium"]),
                str(counts["Low"]),
                str(counts["Info"]),
                f"{payload['overall_risk_score']}/100 ({payload['posture_rating']})",
            ],
        ],
        colWidths=[0.85 * inch, 0.85 * inch, 0.85 * inch, 0.85 * inch, 0.85 * inch, 2.2 * inch],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F1420")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 14))
    story.append(Paragraph(f"Vulnerability Findings ({payload['total_findings']})", h2_style))

    if not payload["vulnerabilities"]:
        story.append(Paragraph("No active vulnerabilities recorded for this target.", body_style))
    else:
        for idx, v in enumerate(payload["vulnerabilities"], start=1):
            cve_part = f" | {escape(v['cve_id'])}" if v.get("cve_id") else ""
            story.append(
                Paragraph(
                    f"<b>{idx}. [{escape(v['severity'])} | CVSS {v['cvss_score']}{cve_part}] {escape(v['title'])}</b>",
                    ParagraphStyle("FindingTitle", parent=styles["Heading3"], fontSize=10.5, spaceBefore=8, spaceAfter=3),
                )
            )
            story.append(Paragraph(f"<b>Category:</b> {escape(v['category'])} | <b>Status:</b> {escape(v['status'])}", body_style))
            story.append(Paragraph(f"<b>Description:</b> {escape(v['description'])}", body_style))
            story.append(Paragraph(f"<b>Evidence:</b> {escape(v['evidence'][:400])}", body_style))
            story.append(Paragraph(f"<b>Impact:</b> {escape(v['impact'])}", body_style))
            story.append(Paragraph(f"<b>Remediation:</b> {escape(v['remediation'])}", body_style))
            if v.get("references"):
                story.append(Paragraph(f"<b>References:</b> {escape(', '.join(v['references'][:3]))}", body_style))

    doc.build(story)
    return buffer.getvalue()
