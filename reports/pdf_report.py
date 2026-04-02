"""
reports/pdf_report.py — ReportLab PDF generator for CloudSentry scan results.
Returns bytes so Streamlit can offer st.download_button.
"""
from __future__ import annotations

import io
from datetime import datetime
from typing import TYPE_CHECKING

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

if TYPE_CHECKING:
    from scanner.engine import ScanResult, Finding

# ─── Colour Palette ──────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#FF4444"),
    "HIGH":     colors.HexColor("#FF8C00"),
    "MEDIUM":   colors.HexColor("#FFD700"),
    "LOW":      colors.HexColor("#90EE90"),
    "INFO":     colors.HexColor("#D3D3D3"),
}

SEVERITY_BG = {
    "CRITICAL": colors.HexColor("#FFE8E8"),
    "HIGH":     colors.HexColor("#FFF3E0"),
    "MEDIUM":   colors.HexColor("#FFFDE7"),
    "LOW":      colors.HexColor("#F1F8E9"),
    "INFO":     colors.HexColor("#F5F5F5"),
}

BRAND_BLUE = colors.HexColor("#1A73E8")
BRAND_DARK = colors.HexColor("#1E1E2E")


def _posture_color(score: float) -> colors.Color:
    if score >= 75:
        return colors.HexColor("#00C853")
    elif score >= 50:
        return colors.HexColor("#FF8F00")
    return colors.HexColor("#D32F2F")


# ─── Styles ──────────────────────────────────────────────────────────────────

def _build_styles():
    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "Title",
            fontSize=28,
            textColor=BRAND_DARK,
            spaceAfter=6,
            alignment=TA_CENTER,
            fontName="Helvetica-Bold",
        ),
        "subtitle": ParagraphStyle(
            "Subtitle",
            fontSize=13,
            textColor=colors.HexColor("#555555"),
            spaceAfter=4,
            alignment=TA_CENTER,
        ),
        "section": ParagraphStyle(
            "Section",
            fontSize=14,
            textColor=BRAND_BLUE,
            spaceBefore=14,
            spaceAfter=6,
            fontName="Helvetica-Bold",
        ),
        "body": ParagraphStyle(
            "Body",
            fontSize=9,
            textColor=BRAND_DARK,
            spaceAfter=4,
            leading=13,
        ),
        "mono": ParagraphStyle(
            "Mono",
            fontSize=8,
            fontName="Courier",
            textColor=BRAND_DARK,
            spaceAfter=2,
            leading=11,
        ),
        "bold": ParagraphStyle(
            "Bold",
            fontSize=10,
            fontName="Helvetica-Bold",
            textColor=BRAND_DARK,
            spaceAfter=4,
        ),
        "cell": ParagraphStyle(
            "Cell",
            fontSize=8,
            textColor=BRAND_DARK,
            leading=10,
        ),
    }
    return styles


# ─── Pages ───────────────────────────────────────────────────────────────────

def _page1_executive_summary(styles, scan_result: "ScanResult", compliance: dict, elements: list):
    """Build Executive Summary page."""
    from scanner.engine import Finding

    elements.append(Paragraph("☁ CloudSentry", styles["title"]))
    elements.append(Paragraph("AWS Security Posture Assessment Report", styles["subtitle"]))
    elements.append(HRFlowable(width="100%", thickness=2, color=BRAND_BLUE, spaceAfter=12))

    # Metadata table
    meta_data = [
        ["Account ID",      scan_result.account_id],
        ["Account Alias",   scan_result.account_alias],
        ["Regions Scanned", ", ".join(scan_result.regions)],
        ["Scan Date",       scan_result.timestamp[:19].replace("T", " ") + " UTC"],
        ["Total Checks",    str(scan_result.total_checks)],
        ["Passed Checks",   str(scan_result.passed_checks)],
    ]
    meta_table = Table(meta_data, colWidths=[4 * cm, 12 * cm])
    meta_table.setStyle(TableStyle([
        ("FONTNAME",  (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",  (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.whitesmoke, colors.white]),
        ("GRID",      (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("PADDING",   (0, 0), (-1, -1), 5),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 12))

    # Posture Score
    elements.append(Paragraph("Security Posture Score", styles["section"]))
    score_color = _posture_color(scan_result.posture_score)
    score_data = [[Paragraph(
        f'<font color="{score_color.hexval()}" size="36"><b>{scan_result.posture_score:.1f}/100</b></font>',
        ParagraphStyle("Score", alignment=TA_CENTER, fontSize=36)
    )]]
    score_table = Table(score_data, colWidths=[16 * cm])
    score_table.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 1, score_color),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FAFAFA")),
    ]))
    elements.append(score_table)
    elements.append(Spacer(1, 12))

    # Severity counts
    elements.append(Paragraph("Findings by Severity", styles["section"]))
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in scan_result.findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    sev_data = [["Severity", "Count"]] + [
        [sev, str(cnt)] for sev, cnt in severity_counts.items()
    ]
    sev_table = Table(sev_data, colWidths=[8 * cm, 8 * cm])
    style_cmds = [
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND",  (0, 0), (-1, 0), BRAND_BLUE),
        ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
        ("GRID",        (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("ALIGN",       (1, 0), (1, -1), "CENTER"),
        ("FONTSIZE",    (0, 0), (-1, -1), 9),
        ("PADDING",     (0, 0), (-1, -1), 5),
    ]
    for i, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], start=1):
        if severity_counts[sev] > 0:
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), SEVERITY_BG[sev]))
    sev_table.setStyle(TableStyle(style_cmds))
    elements.append(sev_table)
    elements.append(Spacer(1, 12))

    # Compliance scores
    elements.append(Paragraph("Compliance Summary", styles["section"]))
    cis_score = compliance.get("cis", {}).get("score", 0)
    nist_score = compliance.get("nist", {}).get("score", 0)
    comp_data = [
        ["Framework", "Score", "Status"],
        ["CIS AWS Benchmark v2.0", f"{cis_score:.1f}%", "PASS" if cis_score >= 70 else "FAIL"],
        ["NIST SP 800-53 Rev 5",  f"{nist_score:.1f}%", "PASS" if nist_score >= 70 else "FAIL"],
    ]
    comp_table = Table(comp_data, colWidths=[8 * cm, 4 * cm, 4 * cm])
    comp_table.setStyle(TableStyle([
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_BLUE),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("ALIGN",      (1, 0), (-1, -1), "CENTER"),
        ("FONTSIZE",   (0, 0), (-1, -1), 9),
        ("PADDING",    (0, 0), (-1, -1), 5),
    ]))
    elements.append(comp_table)
    elements.append(Spacer(1, 12))

    # Top 5 critical findings
    critical_findings = [f for f in scan_result.findings if f.severity == "CRITICAL"][:5]
    if critical_findings:
        elements.append(Paragraph("Top Critical Findings", styles["section"]))
        top_data = [["#", "Service", "Resource", "Finding"]]
        for i, f in enumerate(critical_findings, 1):
            top_data.append([
                str(i),
                f.service,
                Paragraph(f.resource_id[:30], styles["cell"]),
                Paragraph(f.title[:80], styles["cell"]),
            ])
        top_table = Table(top_data, colWidths=[0.8 * cm, 2.5 * cm, 4 * cm, 8.7 * cm])
        top_table.setStyle(TableStyle([
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_BLUE),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [SEVERITY_BG["CRITICAL"], colors.white]),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("PADDING",    (0, 0), (-1, -1), 5),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(top_table)


def _page2_all_findings(styles, scan_result: "ScanResult", elements: list):
    """Build all-findings table page."""
    elements.append(PageBreak())
    elements.append(Paragraph("All Findings", styles["section"]))
    elements.append(Spacer(1, 6))

    headers = ["Sev", "Rule", "Service", "Resource", "Title", "CIS", "NIST"]
    rows = [headers]

    for f in sorted(scan_result.findings, key=lambda x: -x.severity_score):
        rows.append([
            f.severity[:4],
            f.rule_id,
            f.service,
            Paragraph(f.resource_id[:25], styles["cell"]),
            Paragraph(f.title[:60], styles["cell"]),
            ", ".join(f.cis_control_ids) or "-",
            ", ".join(f.nist_control_ids) or "-",
        ])

    col_widths = [1.5 * cm, 1.5 * cm, 2.0 * cm, 3.5 * cm, 6.0 * cm, 1.8 * cm, 2.2 * cm]
    table = Table(rows, colWidths=col_widths, repeatRows=1)

    style_cmds = [
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_BLUE),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("GRID",       (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ("FONTSIZE",   (0, 0), (-1, -1), 7),
        ("PADDING",    (0, 0), (-1, -1), 4),
        ("VALIGN",     (0, 0), (-1, -1), "TOP"),
    ]
    for i, f in enumerate(sorted(scan_result.findings, key=lambda x: -x.severity_score), 1):
        bg = SEVERITY_BG.get(f.severity, colors.white)
        style_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))

    table.setStyle(TableStyle(style_cmds))
    elements.append(table)


def _page3_remediation(styles, scan_result: "ScanResult", elements: list):
    """Build remediation guide for CRITICAL and HIGH findings."""
    elements.append(PageBreak())
    elements.append(Paragraph("Remediation Guide", styles["section"]))
    elements.append(Paragraph(
        "Steps to resolve all CRITICAL and HIGH severity findings.", styles["body"]
    ))
    elements.append(Spacer(1, 8))

    priority_findings = [
        f for f in sorted(scan_result.findings, key=lambda x: -x.severity_score)
        if f.severity in ("CRITICAL", "HIGH")
    ]

    for f in priority_findings:
        # Finding header
        elements.append(HRFlowable(width="100%", thickness=1, color=SEVERITY_COLORS[f.severity], spaceAfter=4))
        elements.append(Paragraph(
            f'<font color="{SEVERITY_COLORS[f.severity].hexval()}"><b>[{f.severity}]</b></font> '
            f'{f.title}',
            styles["bold"]
        ))
        elements.append(Paragraph(f"Resource: {f.resource_arn}", styles["mono"]))
        elements.append(Paragraph(f"Rule: {f.rule_id} | Service: {f.service} | Score: {f.severity_score}/10", styles["body"]))
        elements.append(Spacer(1, 4))

        # Remediation steps
        elements.append(Paragraph("<b>Remediation Steps:</b>", styles["body"]))
        for line in f.remediation_steps.strip().split("\n"):
            if line.strip():
                elements.append(Paragraph(line.strip(), styles["body"]))

        # Terraform snippet
        if f.remediation_terraform:
            elements.append(Paragraph("<b>Terraform:</b>", styles["body"]))
            for line in f.remediation_terraform.split("\n"):
                elements.append(Paragraph(line or "&nbsp;", styles["mono"]))

        # CLI command
        if f.remediation_cli:
            elements.append(Paragraph("<b>AWS CLI:</b>", styles["body"]))
            for line in f.remediation_cli.split("\n"):
                elements.append(Paragraph(line or "&nbsp;", styles["mono"]))

        elements.append(Spacer(1, 10))


# ─── Public Entry Point ───────────────────────────────────────────────────────

def generate_pdf(scan_result: "ScanResult", compliance: dict) -> bytes:
    """
    Generate a professional PDF report.
    Returns raw bytes suitable for st.download_button.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
    )
    styles = _build_styles()
    elements: list = []

    _page1_executive_summary(styles, scan_result, compliance, elements)
    _page2_all_findings(styles, scan_result, elements)
    _page3_remediation(styles, scan_result, elements)

    doc.build(elements)
    return buffer.getvalue()
