"""Generate authenticated, privacy-conscious PDF security reports."""

from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from src.database import get_security_overview, get_advanced_analytics


class SecurityReportService:
    def __init__(self, database_path):
        self.database_path = database_path

    def build_pdf(self, start_date=None, end_date=None):
        overview = get_security_overview(self.database_path)
        analytics = get_advanced_analytics(
            self.database_path,
            start_date=start_date,
            end_date=end_date,
        )
        stream = BytesIO()
        document = SimpleDocTemplate(
            stream,
            pagesize=A4,
            rightMargin=0.55 * inch,
            leftMargin=0.55 * inch,
            topMargin=0.55 * inch,
            bottomMargin=0.55 * inch,
            title="Sentinel AI Security Report",
        )
        styles = getSampleStyleSheet()
        story = [
            Paragraph("Sentinel AI — Security Report", styles["Title"]),
            Spacer(1, 12),
            Paragraph(
                "This report contains stored project activity only. "
                "ML scores and reputation results are indicators, not guarantees of safety.",
                styles["BodyText"],
            ),
            Spacer(1, 12),
            Paragraph("Security Overview", styles["Heading2"]),
        ]
        counts = overview["counts"]
        totals = overview["analysed"]
        total_events = (
            counts["safe"] + counts["suspicious"]
            + counts["high_risk"] + counts["unknown"]
        )
        rows = [
            ["Metric", "Value"],
            ["Total events", str(total_events)],
            ["Safe events", str(counts["safe"])],
            ["Suspicious events", str(counts["suspicious"])],
            ["High-risk events", str(counts["high_risk"])],
            ["Unknown / failed events", str(counts["unknown"])],
            ["Calls analysed", str(totals["call"])],
            ["Messages analysed", str(totals["sms"])],
            ["URLs analysed", str(totals["url"])],
        ]
        table = Table(rows, colWidths=[3.7 * inch, 2.2 * inch])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3650")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#6b7890")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN", (1, 1), (1, -1), "RIGHT"),
        ]))
        story.extend([
            table,
            Spacer(1, 12),
            Paragraph("Filtered Analytics", styles["Heading2"]),
        ])
        filtered = analytics["overview"]
        filtered_rows = [
            ["Metric", "Value"],
            ["Selected-period events", str(filtered["total_events"])],
            ["Safe", str(filtered["safe"])],
            ["Suspicious", str(filtered["suspicious"])],
            ["High risk", str(filtered["high_risk"])],
            ["Unknown", str(filtered["unknown"])],
            ["Unread alerts", str(filtered["unread_alerts"])],
        ]
        filtered_table = Table(filtered_rows, colWidths=[3.7 * inch, 2.2 * inch])
        filtered_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3650")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#6b7890")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN", (1, 1), (1, -1), "RIGHT"),
        ]))
        story.extend([
            filtered_table,
            Spacer(1, 12),
            Paragraph(
                "No private message bodies, sender names, phone numbers, or URL paths/query "
                "strings are included in this report.",
                styles["BodyText"],
            ),
        ])
        document.build(story)
        return stream.getvalue()
