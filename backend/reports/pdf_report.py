"""PDF security report generation (ReportLab)."""
import math
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

SEV_COLORS = {
    "critical": "#ff3b5c",
    "high": "#ff7a1a",
    "medium": "#ffc933",
    "low": "#3d8bff",
    "info": "#8a94a8",
}
ORDER = ["critical", "high", "medium", "low", "info"]
INK, MUTED = colors.HexColor("#14203A"), colors.HexColor("#5B6B85")
NAVY, WHITE = colors.HexColor("#0B1122"), colors.white

_AV = {"N": 5, "A": 4, "L": 2, "P": 1}
_AC = {"L": 1, "H": -1}
_PR = {"N": 1, "L": 0, "H": -1}
_UI = {"N": 1, "R": -1}
_IMPACT = {"H": 2, "L": 1, "N": 0}


def _p(text, style):
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)


def _grade(score):
    return next((g for threshold, g in [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")]
                 if score >= threshold), "F")


def _cvss_position(vector):
    """Map CVSS exploitability metrics to likelihood and CIA metrics to impact."""
    metrics = dict(part.split(":") for part in vector.replace("CVSS:3.1/", "").split("/"))
    likelihood = max(1, min(5, _AV[metrics["AV"]] + _AC[metrics["AC"]] +
                            _PR[metrics["PR"]] + _UI[metrics["UI"]]))
    impact_units = sum(_IMPACT[metrics[key]] for key in ("C", "I", "A"))
    impact = max(1, min(5, math.ceil(impact_units * 5 / 6)))
    return likelihood, impact


def _risk_color(likelihood, impact):
    score = likelihood * impact
    band = "critical" if score >= 20 else "high" if score >= 14 else "medium" if score >= 8 else "low"
    return colors.HexColor(SEV_COLORS[band])


def _cell_style(base, bg):
    """Readable matrix numbers: white text on dark cells, dark text on light cells."""
    luminance = 0.299 * bg.red + 0.587 * bg.green + 0.114 * bg.blue
    return ParagraphStyle("cell", parent=base, fontName="Helvetica-Bold", fontSize=11, alignment=1,
                          textColor=(WHITE if luminance < 0.6 else INK))


def _risk_matrix(findings, small):
    buckets = [[0 for _ in range(5)] for _ in range(5)]
    scored = 0
    for finding in findings:
        if not finding.cvss_vector:
            continue
        likelihood, impact = _cvss_position(finding.cvss_vector)
        buckets[5 - likelihood][impact - 1] += 1
        scored += 1

    data = [[_p("Likelihood ↓ / Impact →", small)] +
            [_p(str(value), small) for value in range(1, 6)]]
    for row, likelihood in enumerate(range(5, 0, -1), start=1):
        data.append([_p(str(likelihood), small)] +
                    [_p(str(buckets[row - 1][impact - 1]), _cell_style(small, _risk_color(likelihood, impact))) for impact in range(1, 6)])

    table = Table(data, colWidths=[35 * mm] + [27 * mm] * 5, rowHeights=[9 * mm] * 6)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E7ECF5")),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#E7ECF5")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for row, likelihood in enumerate(range(5, 0, -1), start=1):
        for col, impact in enumerate(range(1, 6), start=1):
            style.append(("BACKGROUND", (col, row), (col, row), _risk_color(likelihood, impact)))
            style.append(("TEXTCOLOR", (col, row), (col, row), WHITE))
    table.setStyle(TableStyle(style))
    return table, scored


def build_pdf(scan, findings, counts, risk_level, risk_score) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"APIShield report #{scan.id}", author="APIShield")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=INK, fontSize=22, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=INK, spaceBefore=12, spaceAfter=6, keepWithNext=True)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("s", parent=body, fontSize=8.5, textColor=MUTED)
    mono = ParagraphStyle("m", parent=body, fontName="Courier", fontSize=8, leading=10.5,
                          backColor=colors.HexColor("#F1F4F9"), borderPadding=4)
    ft = ParagraphStyle("ft", parent=body, fontName="Helvetica-Bold", fontSize=11, textColor=INK)
    cover_title = ParagraphStyle("cover-title", parent=h1, textColor=WHITE, fontSize=19, leading=23)
    cover_meta = ParagraphStyle("cover-meta", parent=body, textColor=colors.HexColor("#CBD5EA"), fontSize=9)
    grade_style = ParagraphStyle("grade", parent=cover_title, alignment=1, fontSize=15, leading=19)

    def fmt(date):
        return date.strftime("%Y-%m-%d %H:%M UTC") if date else "—"

    synthetic_demo = (
        str(scan.name).startswith("DEMO - ")
        and scan.requests_made == 0
    )

    grade = _grade(risk_score)
    grade_color = colors.HexColor({"A": "#15803D", "B": "#16A34A", "C": "#CA8A04",
                                   "D": "#EA580C", "E": "#C2410C", "F": "#BE123C"}[grade])
    cover = Table([
        [_p(
            "APIShield Demonstration Report"
            if synthetic_demo else "APIShield Security Assessment",
            cover_title
        ),
         _p(f"GRADE {grade}\n{risk_score}/100", grade_style)],
        [_p(f"{scan.name} · Scan #{scan.id}\nTarget: {scan.target.url}\nAssessment date: {fmt(scan.created_at)}",
            cover_meta), _p(f"Overall risk: {risk_level.upper()}", cover_meta)],
    ], colWidths=[118 * mm, 54 * mm], rowHeights=[22 * mm, 26 * mm])
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), NAVY),
        ("BACKGROUND", (1, 0), (1, 0), grade_color),
        ("BACKGROUND", (1, 1), (1, 1), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story = [cover, Spacer(1, 10), _p("Executive summary", h2)]
    total = sum(counts.values())
    confirmed = sum(1 for finding in findings if finding.confidence == "confirmed")
    possible = sum(1 for finding in findings if finding.confidence != "confirmed")
    if synthetic_demo:
        story.append(_p(
            "SYNTHETIC DEMONSTRATION ONLY. "
            "No live security testing was performed. "
            "All findings, confidence labels, scores and risk ratings "
            "are illustrative examples, not verified vulnerabilities. "
            f"This demonstration contains {total} sample finding(s): " +
            ", ".join(f"{counts.get(key, 0)} {key}" for key in ORDER),
            body
        ))
    else:
        story.append(_p(
            f"This assessment produced {total} finding(s): " +
            ", ".join(f"{counts.get(key, 0)} {key}" for key in ORDER) +
            f". {confirmed} are confirmed by direct evidence and {possible} are possible indicators requiring "
            "manual verification. The posture score follows the project's weighted severity penalty. "
            "A clean result covers only the checks that ran and is not proof of security.", body))

    meta = [["Started", fmt(scan.started_at)], ["Finished", fmt(scan.finished_at)],
            ["Requests sent", str(scan.requests_made)], ["Generated", fmt(datetime.now(timezone.utc))]]
    table = Table([[_p(label, small), _p(value, body)] for label, value in meta], colWidths=[32 * mm, 140 * mm])
    table.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#D5DCE8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story += [table, _p("Findings by severity", h2)]

    # FINAL EMPTY CHART
    if total == 0:
        story.append(_p(
            "No findings were identified by the executed checks. "
            "All severity counts are zero.", body
        ))
    else:
        drawing = Drawing(170 * mm, 50 * mm)
        chart = HorizontalBarChart()
        chart.x, chart.y, chart.width, chart.height = 40, 5, 330, 85
        chart.data = [[counts.get(key, 0) for key in reversed(ORDER)]]
        chart.categoryAxis.categoryNames = [key.capitalize() for key in reversed(ORDER)]
        chart.categoryAxis.labels.fontSize = 8
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(max(counts.values(), default=0), 1) + 1
        chart.valueAxis.valueStep = 1
        chart.valueAxis.labels.fontSize = 8
        chart.bars.strokeColor = None
        for index, key in enumerate(reversed(ORDER)):
            chart.bars[(0, index)].fillColor = colors.HexColor(SEV_COLORS[key])
        drawing.add(chart)
        story.append(drawing)
    story.append(_p("Likelihood x impact matrix", h2))
    matrix, scored_findings = _risk_matrix(findings, small)
    story += [matrix, Spacer(1, 4),
              _p(f"Cells count CVSS-scored findings ({scored_findings}); findings without a CVSS vector "
                 "are excluded. Likelihood is derived from CVSS attack vector, complexity, privileges and user "
                 "interaction; impact is derived from confidentiality, integrity and availability.", small)]

    import json

    try:
        assessments = json.loads(
            getattr(scan, "assessment_records", None) or "[]"
        )
    except (TypeError, ValueError):
        assessments = []

    if not isinstance(assessments, list):
        assessments = []

    story.append(_p("Security control assessment", h2))

    if not assessments:
        story.append(_p(
            "Structured assessment records are unavailable "
            "for this scan.", body
        ))

    # FINAL ASSESSMENT DISPLAY
    check_names = {
        "test-account-login": "Test account authentication",
        "headers": "Security response headers",
        "cors": "Cross-origin resource sharing",
        "errors": "Error information disclosure",
        "auth-missing": "Authentication enforcement",
        "data-exposure": "Sensitive property exposure",
        "bfla": "Function-level authorization",
        "bola": "Object-level authorization",
        "jwt-auth-controls": "JWT authentication controls",
        "rate-limit": "Rate limiting",
    }

    for record in assessments:
        check = record.get("check", "")
        status = record.get("status", "")

        if check == "test-account-login":
            if status == "NOT_DETECTED":
                status = "SUCCESSFUL"

        elif status == "DETECTED":
            ids = set(record.get("finding_ids", []))

            related = [
                finding for finding in findings
                if finding.check_id in ids
            ]

            if related:
                confirmed = any(
                    finding.confidence == "confirmed"
                    for finding in related
                )

                possible = any(
                    finding.confidence == "possible"
                    for finding in related
                )

                if confirmed and possible:
                    status = "CONFIRMED AND POSSIBLE"

                elif confirmed:
                    status = "CONFIRMED"

                elif possible:
                    status = "POSSIBLE - REVIEW REQUIRED"

        story.append(_p(
            f"{check_names.get(check, check)}: "
            f"{status} | "
            f"Requests: {record.get('requests', 0)}",
            body
        ))

        evidence = record.get("assessment", {})

        for key, value in evidence.items():
            story.append(_p(
                f"{key.replace('_', ' ').title()}: {value}",
                small
            ))

    story.append(_p(
        "Not detected means the executed checks did not "
        "identify the tested condition. It is not proof "
        "of complete API security.", small
    ))

    story.append(_p("Vulnerability details", h2))

    if not findings:
        story.append(_p("No findings were produced by the checks that were run. This is not proof that the API is secure; "
                        "see the limitations section.", body))
    for index, finding in enumerate(findings, 1):
        severity_color = colors.HexColor(SEV_COLORS.get(finding.severity, SEV_COLORS["info"]))
        heading = Table([[_p(f"{index}. {finding.title}", ft),
                          _p(finding.severity.upper(),
                             ParagraphStyle(f"severity-{index}", parent=body, textColor=WHITE, alignment=1,
                                            fontName="Helvetica-Bold"))]],
                        colWidths=[142 * mm, 30 * mm])
        heading.setStyle(TableStyle([
            ("BACKGROUND", (1, 0), (1, 0), severity_color),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW", (0, 0), (-1, 0), 0.5, severity_color),
        ]))
        cvss = (f"CVSS 3.1: {finding.cvss_score} ({finding.cvss_vector})"
                if finding.cvss_score is not None else "CVSS: not scored (no applicable vector assigned)")
        block = [
            heading,
            _p(f"{finding.method} {finding.endpoint} | {finding.owasp_id} {finding.owasp_name} | "
               f"{finding.confidence.upper()} | {cvss}", small),
            Spacer(1, 3), _p(finding.description, body),
            Spacer(1, 3), _p("Evidence", small), _p(finding.evidence, mono),
            Spacer(1, 2), _p("Recommended fix", small), _p(finding.remediation, body), Spacer(1, 6),
        ]
        story.append(KeepTogether(block))

    story += [
        _p("Methodology", h2),
        _p("Findings are mapped to the OWASP API Security Top 10 (2023). Confirmed findings with an applicable "
           "catalog vector receive a CVSS v3.1 base score. Other findings may remain unscored. "
           "Possible findings require manual verification. The posture score is 100 minus twice the weighted severity sum (Critical 10, High 7, "
           "Medium 4, Low 1), floored at zero. Checks use low-impact probes and a fixed request budget.", body),
        _p("Limitations", h2),
        _p("Coverage is limited to the configured checks and paths. Implemented checks address selected conditions in API1, API2, API3, API4, API5 and API8. This is not comprehensive OWASP API Top 10 coverage. Possible findings and inconclusive checks require review. Business-logic flaws, injection, and many "
           "authorization issues require manual assessment. A clean report does not prove an API is secure. "
           "Only assess systems you own or are explicitly authorized to test.", body),
    ]

    def footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, "APIShield — authorized security testing only")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {_doc.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
