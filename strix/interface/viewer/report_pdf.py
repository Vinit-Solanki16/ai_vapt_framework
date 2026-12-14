"""Build and encrypt an enterprise-grade PDF VAPT report for a run.

Rendered locally with ReportLab (no browser or heavy system dependencies)
with a clean white background, navy-blue executive typography, clickable Table
of Contents, running headers/footers with Page X of Y, vector charts, strict
evidence/verification separation, dual-hash redaction traceability, coverage
matrix, GAP-1/GAP-2 research telemetry, and AI execution statistics.
"""

from __future__ import annotations

import html
import re
import secrets
from datetime import UTC, datetime
from io import BytesIO
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt
from pypdf import PdfReader, PdfWriter
from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from strix.interface.viewer.transcript import (
    primary_target,
    read_run_summary,
    read_vulnerabilities,
)
from strix.report.evidence import sanitize_finding_for_export, sanitize_sensitive_report_text


if TYPE_CHECKING:
    from pathlib import Path

    from markdown_it.token import Token


# Enterprise white + navy palette
_NAVY = colors.HexColor("#0F2B46")
_SLATE_BLUE = colors.HexColor("#1E3A5F")
_ACCENT_BLUE = colors.HexColor("#2563EB")
_INK = _NAVY
_TEXT = colors.HexColor("#1E293B")
_MUTED = colors.HexColor("#64748B")
_FAINT = colors.HexColor("#94A3B8")
_BORDER = colors.HexColor("#CBD5E1")
_LIGHT_BG = colors.HexColor("#F8FAFC")
_SOFT_NAVY = colors.HexColor("#EFF6FF")
_VERIFIED_GREEN = colors.HexColor("#15803D")
_UNCONFIRMED_AMBER = colors.HexColor("#B45309")

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_COLORS = {
    "critical": colors.HexColor("#991B1B"),
    "high": colors.HexColor("#C2410C"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#1D4ED8"),
    "info": colors.HexColor("#475569"),
}

_SANS = "Helvetica"
_SANS_BOLD = "Helvetica-Bold"
_MONO = "Courier"

_PAGE_W, _PAGE_H = A4
_CONTENT_W = _PAGE_W - 36 * mm
_INLINE_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).disable(
    ["autolink", "image", "link"]
)
_UNSAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")
_FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)\n?```$", re.DOTALL)


def _normalize_text(value: Any) -> str:
    """Normalize characters that ReportLab cannot safely serialize."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_TEXT_RE.sub("\ufffd", text)


def _esc(value: Any) -> str:
    """Escape a value for ReportLab's Paragraph markup."""
    return html.escape(_normalize_text(value)).replace("\n", "<br/>")


class _NumberedCanvas(pdfcanvas.Canvas):  # type: ignore[misc]  # reportlab base is untyped
    """Two-pass canvas that prints 'Page X of Y' in the footer after the cover page."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 - reportlab API
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_states)
        for index, state in enumerate(self._saved_states):
            self.__dict__.update(state)
            if index > 0:
                self._draw_page_number(index + 1, total)
            super().showPage()
        super().save()

    def _draw_page_number(self, page: int, total: int) -> None:
        self.setFont(_SANS, 8)
        self.setFillColor(_MUTED)
        self.drawRightString(_PAGE_W - 18 * mm, 12 * mm, f"Page {page} of {total}")


class _EnterpriseDocTemplate(BaseDocTemplate):  # type: ignore[misc]
    """Multi-build document template with Cover/Content page templates and TOC hooks."""

    def __init__(self, filename: Any, run_name: str, report_id: str, **kwargs: Any) -> None:
        super().__init__(filename, **kwargs)
        self.run_name = run_name
        self.report_id = report_id

        cover_frame = Frame(
            18 * mm, 18 * mm, _CONTENT_W, _PAGE_H - 36 * mm, id="cover_frame", showBoundary=0
        )
        content_frame = Frame(
            18 * mm, 20 * mm, _CONTENT_W, _PAGE_H - 42 * mm, id="content_frame", showBoundary=0
        )

        self.addPageTemplates(
            [
                PageTemplate(id="Cover", frames=[cover_frame], onPage=self._draw_cover_bg),
                PageTemplate(id="Content", frames=[content_frame], onPage=self._draw_chrome),
            ]
        )

    def _draw_cover_bg(self, c: pdfcanvas.Canvas, doc: Any) -> None:
        c.saveState()
        c.setFillColor(_NAVY)
        c.rect(0, _PAGE_H - 12 * mm, _PAGE_W, 12 * mm, fill=1, stroke=0)
        c.setFillColor(_ACCENT_BLUE)
        c.rect(0, _PAGE_H - 13.5 * mm, _PAGE_W, 1.5 * mm, fill=1, stroke=0)
        c.restoreState()

    def _draw_chrome(self, c: pdfcanvas.Canvas, doc: Any) -> None:
        c.saveState()
        # Running header
        y_hdr = _PAGE_H - 13 * mm
        c.setStrokeColor(_BORDER)
        c.setLineWidth(0.6)
        c.line(18 * mm, y_hdr - 3 * mm, _PAGE_W - 18 * mm, y_hdr - 3 * mm)
        c.setFont(_SANS_BOLD, 8)
        c.setFillColor(_NAVY)
        c.drawString(18 * mm, y_hdr, "AI-VAPT 1.0  |  SECURITY ASSESSMENT REPORT")
        c.setFont(_SANS, 8)
        c.setFillColor(_MUTED)
        c.drawRightString(_PAGE_W - 18 * mm, y_hdr, f"Run: {self.run_name}  |  CONFIDENTIAL")

        # Running footer left/center (page X of Y drawn on right by _NumberedCanvas)
        y_ftr = 12 * mm
        c.line(18 * mm, y_ftr + 4.5 * mm, _PAGE_W - 18 * mm, y_ftr + 4.5 * mm)
        c.setFont(_SANS, 8)
        c.setFillColor(_MUTED)
        c.drawString(18 * mm, y_ftr, f"Report ID: {self.report_id}  |  Evidence-Based VAPT")
        c.restoreState()

    def afterFlowable(self, flowable: Flowable) -> None:  # noqa: N802 - reportlab API
        toc_level = getattr(flowable, "_toc_level", None)
        toc_title = getattr(flowable, "_toc_title", None)
        if toc_level is not None and toc_title:
            key = f"toc_{re.sub(r'[^a-zA-Z0-9]+', '_', toc_title)[:40]}_{self.page}"
            self.canv.bookmarkPage(key)
            self.notify("TOCEntry", (toc_level, toc_title, self.page, key))


class _LogoMark(Flowable):  # type: ignore[misc]
    """Inline rounded-square AI-VAPT emblem."""

    def __init__(self, size: float = 34) -> None:
        super().__init__()
        self.size = size
        self.width = size
        self.height = size

    def draw(self) -> None:
        c = self.canv
        s = self.size
        c.setFillColor(_NAVY)
        c.roundRect(0, 0, s, s, s * 0.22, fill=1, stroke=0)
        c.setFillColor(_ACCENT_BLUE)
        c.roundRect(s * 0.12, s * 0.12, s * 0.76, s * 0.14, 2, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont(_SANS_BOLD, s * 0.36)
        c.drawCentredString(s / 2, s * 0.42, "AV")


def _styles() -> dict[str, ParagraphStyle]:
    styles: dict[str, ParagraphStyle] = {}
    styles["wordmark"] = ParagraphStyle(
        "Wordmark", fontName=_SANS_BOLD, fontSize=18, leading=22, textColor=_NAVY
    )
    styles["badge_label"] = ParagraphStyle(
        "BadgeLabel", fontName=_SANS_BOLD, fontSize=9, leading=12, textColor=_ACCENT_BLUE
    )
    styles["cover_title"] = ParagraphStyle(
        "CoverTitle", fontName=_SANS_BOLD, fontSize=28, leading=34, textColor=_NAVY
    )
    styles["cover_org"] = ParagraphStyle(
        "CoverOrg", fontName=_SANS, fontSize=12.5, leading=17, textColor=_SLATE_BLUE
    )
    styles["meta_label"] = ParagraphStyle(
        "MetaLabel", fontName=_SANS_BOLD, fontSize=8, leading=11, textColor=_MUTED
    )
    styles["meta_value"] = ParagraphStyle(
        "MetaValue", fontName=_SANS, fontSize=9.5, leading=13, textColor=_TEXT
    )
    styles["section"] = ParagraphStyle(
        "Section",
        fontName=_SANS_BOLD,
        fontSize=15,
        leading=20,
        textColor=_NAVY,
        spaceBefore=6,
        spaceAfter=4,
    )
    styles["subsection"] = ParagraphStyle(
        "SubSection",
        fontName=_SANS_BOLD,
        fontSize=11.5,
        leading=15,
        textColor=_SLATE_BLUE,
        spaceBefore=10,
        spaceAfter=4,
    )
    styles["finding"] = ParagraphStyle(
        "Finding", fontName=_SANS_BOLD, fontSize=11.5, leading=15, textColor=_NAVY, spaceBefore=4
    )
    styles["field_label"] = ParagraphStyle(
        "FieldLabel",
        fontName=_SANS_BOLD,
        fontSize=8,
        leading=11,
        textColor=_SLATE_BLUE,
        spaceBefore=7,
        spaceAfter=2,
    )
    styles["body"] = ParagraphStyle(
        "Body", fontName=_SANS, fontSize=9.2, leading=13.5, textColor=_TEXT, spaceAfter=5
    )
    styles["small"] = ParagraphStyle(
        "Small", fontName=_SANS, fontSize=8.2, leading=11.5, textColor=_TEXT, spaceAfter=3
    )
    styles["small_muted"] = ParagraphStyle(
        "SmallMuted", fontName=_SANS, fontSize=8, leading=11, textColor=_MUTED, spaceAfter=3
    )
    styles["th"] = ParagraphStyle(
        "TableHeader", fontName=_SANS_BOLD, fontSize=8.2, leading=11, textColor=colors.white
    )
    styles["td"] = ParagraphStyle(
        "TableCell", fontName=_SANS, fontSize=8.2, leading=11, textColor=_TEXT
    )
    styles["td_mono"] = ParagraphStyle(
        "TableCellMono", fontName=_MONO, fontSize=7.5, leading=10, textColor=_TEXT
    )
    styles["md_heading"] = ParagraphStyle(
        "MdHeading",
        fontName=_SANS_BOLD,
        fontSize=10.2,
        leading=14,
        textColor=_NAVY,
        spaceBefore=8,
        spaceAfter=3,
    )
    styles["bullet"] = ParagraphStyle(
        "Bullet",
        fontName=_SANS,
        fontSize=9.2,
        leading=13.5,
        textColor=_TEXT,
        leftIndent=14,
        firstLineIndent=-10,
        spaceAfter=2.5,
    )
    styles["meta_inline"] = ParagraphStyle(
        "MetaInline", fontName=_SANS, fontSize=8.5, leading=12, textColor=_MUTED, spaceBefore=2
    )
    styles["code"] = ParagraphStyle(
        "Code",
        fontName=_MONO,
        fontSize=7.4,
        leading=10,
        textColor=_TEXT,
        backColor=_LIGHT_BG,
        borderColor=_BORDER,
        borderWidth=0.5,
        borderPadding=6,
        spaceBefore=8,
        spaceAfter=8,
    )
    styles["count"] = ParagraphStyle(
        "Count", fontName=_SANS_BOLD, fontSize=22, leading=26, alignment=TA_CENTER
    )
    styles["count_label"] = ParagraphStyle(
        "CountLabel",
        fontName=_SANS_BOLD,
        fontSize=7.5,
        leading=10,
        textColor=_MUTED,
        alignment=TA_CENTER,
        spaceBefore=2,
    )
    styles["badge"] = ParagraphStyle(
        "Badge",
        fontName=_SANS_BOLD,
        fontSize=8,
        leading=10,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    styles["confidential"] = ParagraphStyle(
        "Confidential",
        fontName=_SANS_BOLD,
        fontSize=8.5,
        leading=11,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    styles["callout"] = ParagraphStyle(
        "Callout",
        fontName=_SANS,
        fontSize=8.8,
        leading=12.5,
        textColor=_NAVY,
        backColor=_SOFT_NAVY,
        borderColor=_ACCENT_BLUE,
        borderWidth=0.75,
        borderPadding=8,
        spaceBefore=6,
        spaceAfter=8,
    )
    return styles


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _fmt_time(raw: Any) -> str:
    parsed = _parse_time(raw)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed else "n/a"


def _duration(start: Any, end: Any, duration_seconds: Any = None) -> str:
    if duration_seconds is not None:
        try:
            seconds = int(float(duration_seconds))
            if seconds >= 0:
                hours, remainder = divmod(seconds, 3600)
                minutes, secs = divmod(remainder, 60)
                if hours:
                    return f"{hours}h {minutes}m {secs}s"
                if minutes:
                    return f"{minutes}m {secs}s"
                return f"{secs}s"
        except (ValueError, TypeError):
            pass
    start_dt = _parse_time(start)
    end_dt = _parse_time(end)
    if not start_dt or not end_dt:
        return "n/a"
    try:
        seconds = int((end_dt - start_dt).total_seconds())
    except (OverflowError, TypeError):
        return "n/a"
    if seconds < 0:
        return "n/a"
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _normalize_severity(value: Any) -> str:
    severity = str(value or "").lower().strip()
    if severity == "informational":
        return "info"
    return severity if severity in _SEVERITY_COLORS else "low"


def _pill_badge(styles: dict[str, ParagraphStyle], label: str, bg_color: Any) -> Table:
    cell = Paragraph(_esc(label), styles["badge"])
    w = max(46, len(label) * 5.8 + 16)
    table = Table([[cell]], colWidths=[w])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg_color),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _severity_badge(styles: dict[str, ParagraphStyle], severity: Any) -> Table:
    severity = _normalize_severity(severity)
    return _pill_badge(styles, severity.upper(), _SEVERITY_COLORS.get(severity, _MUTED))


def _styled_table(
    rows: list[list[Flowable]],
    col_widths: list[float],
    *,
    repeat_rows: int = 1,
) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=repeat_rows)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _LIGHT_BG]),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _section(
    styles: dict[str, ParagraphStyle], title: str, *, toc_level: int | None = 0
) -> Table:
    """Section heading with navy underline rule and optional TOC registration."""
    p = Paragraph(_esc(title), styles["section"])
    table = Table([[p]], colWidths=[_CONTENT_W])
    table.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 1.5, _NAVY),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    if toc_level is not None:
        table._toc_level = toc_level
        table._toc_title = title
    table.keepWithNext = True
    return table


def _subsection(
    styles: dict[str, ParagraphStyle], title: str, *, toc_level: int | None = 1
) -> Paragraph:
    p = Paragraph(_esc(title), styles["subsection"])
    if toc_level is not None:
        p._toc_level = toc_level
        p._toc_title = title
    p.keepWithNext = True
    return p


def _inline_md(text: str) -> str:
    """Render a safe subset of inline Markdown as ReportLab markup."""
    tokens = _INLINE_MD.parseInline(_normalize_text(text))[0].children or []
    return "".join(_inline_token_markup(token) for token in tokens)


def _inline_token_markup(token: Token) -> str:
    fixed_markup = {
        "strong_open": "<b>",
        "strong_close": "</b>",
        "em_open": "<i>",
        "em_close": "</i>",
        "hardbreak": "<br/>",
        "softbreak": " ",
    }.get(token.type)
    if fixed_markup is not None:
        return fixed_markup
    if token.type == "code_inline":
        return f'<font face="{_MONO}" color="#b31d28">{html.escape(token.content)}</font>'
    return html.escape(token.content)


def _markdown_paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    source = _normalize_text(text)
    try:
        return Paragraph(_inline_md(source), style)
    except ValueError:
        return Paragraph(_esc(source), style)


def _strip_leading_heading(md: str) -> str:
    lines = md.lstrip("\n").split("\n")
    if lines and re.match(r"^#{1,6}\s+", lines[0].strip()):
        return "\n".join(lines[1:]).lstrip("\n")
    return md


def _chunk_code_blocks(text: str, style: ParagraphStyle, max_lines: int = 30) -> list[Flowable]:
    """Split long code/evidence blocks into manageable Paragraphs to prevent LayoutError."""
    lines = _normalize_text(text).split("\n")
    blocks: list[Flowable] = []
    for i in range(0, len(lines), max_lines):
        chunk = "\n".join(lines[i : i + max_lines])
        if len(chunk) > 2200:
            chunk = chunk[:2200] + "\n... [truncated for layout; see JSON artifact for full bytes]"
        blocks.append(Paragraph(_esc(chunk) or "&nbsp;", style))
    return blocks


def _markdown_flowables(md: str, styles: dict[str, ParagraphStyle]) -> list[Flowable]:
    flow: list[Flowable] = []
    para: list[str] = []
    bullets: list[tuple[str, str]] = []

    def flush_para() -> None:
        if para:
            flow.append(_markdown_paragraph(" ".join(para), styles["body"]))
            para.clear()

    def flush_bullets() -> None:
        for marker, item in bullets:
            flow.append(_markdown_paragraph(f"{marker}\u00a0{item}", styles["bullet"]))
        bullets.clear()

    lines = md.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("```"):
            flush_para()
            flush_bullets()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            flow.extend(_chunk_code_blocks("\n".join(code), styles["code"]))
            continue
        if not stripped:
            flush_para()
            flush_bullets()
            i += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_para()
            flush_bullets()
            h_p = _markdown_paragraph(heading.group(2), styles["md_heading"])
            h_p.keepWithNext = True
            flow.append(h_p)
            i += 1
            continue
        ordered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        unordered = re.match(r"^[-*+]\s+(.*)$", stripped)
        if ordered:
            flush_para()
            bullets.append((f"{ordered.group(1)}.", ordered.group(2)))
            i += 1
            continue
        if unordered:
            flush_para()
            bullets.append(("•", unordered.group(1)))
            i += 1
            continue
        flush_bullets()
        para.append(stripped)
        i += 1

    flush_para()
    flush_bullets()
    return flow


def _strip_code_fence(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    match = _FENCE_RE.match(value.strip())
    return match.group(2) if match else value


def _field_block(
    styles: dict[str, ParagraphStyle], label: str, value: Any, *, code: bool = False
) -> list[Flowable]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return []
    lbl = Paragraph(label.upper(), styles["field_label"])
    lbl.keepWithNext = True
    flow: list[Flowable] = [lbl]
    if code:
        flow.extend(_chunk_code_blocks(str(value), styles["code"]))
    else:
        flow.extend(_markdown_flowables(str(value), styles))
    return flow


def is_confirmed_finding(vuln: dict[str, Any]) -> bool:
    """A finding is confirmed ONLY when verified evidence establishes exploitation."""
    return (
        bool(vuln.get("verified"))
        or str(vuln.get("verification_state") or "").strip().lower() == "verified"
    )


def _severity_counts(vulns: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITY_ORDER, 0)
    for v in vulns:
        counts[_normalize_severity(v.get("severity"))] += 1
    return counts


def _cover(
    styles: dict[str, ParagraphStyle], record: dict[str, Any], run_name: str, report_id: str
) -> list[Flowable]:
    header = Table(
        [
            [
                _LogoMark(36),
                Paragraph(
                    "AI-VAPT 1.0<br/><font size='9' color='#64748B'>Autonomous Vulnerability Assessment &amp; Penetration Testing</font>",
                    styles["wordmark"],
                ),
            ]
        ],
        colWidths=[44, _CONTENT_W - 44],
    )
    header.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )

    target = str(record.get("target_url") or primary_target(record) or "Target Scope")
    active_dur = _duration(
        record.get("start_time"),
        record.get("end_time"),
        record.get("active_duration_seconds") or record.get("duration_seconds"),
    )
    wall_dur = _duration(
        record.get("created_at") or record.get("start_time"),
        record.get("end_time") or record.get("completed_at"),
        record.get("wall_clock_duration_seconds"),
    )
    meta_rows = [
        ("REPORT IDENTIFIER", report_id),
        ("ASSESSMENT RUN ID", run_name),
        ("AUTHORIZED TARGET", target),
        ("TARGET IP / STACK", f"{record.get('target_ip') or 'DNS Resolved'}  |  {record.get('tech_stack') or 'web'}"),
        ("SCAN POLICY", f"{str(record.get('scan_mode') or 'deep').upper()} ({record.get('execution_mode') or record.get('mode') or 'autonomous'})"),
        ("FINAL STATUS", str(record.get("status") or "n/a").upper()),
        ("STARTED / COMPLETED", f"{_fmt_time(record.get('created_at') or record.get('start_time'))}  →  {_fmt_time(record.get('end_time'))}"),
        ("DURATION (ACTIVE / WALL)", f"{active_dur} active execution  |  {wall_dur} wall-clock"),
    ]
    meta_table = Table(
        [
            [Paragraph(label, styles["meta_label"]), Paragraph(_esc(value), styles["meta_value"])]
            for label, value in meta_rows
        ],
        colWidths=[46 * mm, _CONTENT_W - 46 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BACKGROUND", (0, 0), (-1, -1), _LIGHT_BG),
                ("BOX", (0, 0), (-1, -1), 0.75, _BORDER),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    confidential = Table(
        [
            [
                Paragraph(
                    "CONFIDENTIAL — FOR AUTHORIZED RECIPIENTS ONLY",
                    styles["confidential"],
                )
            ]
        ],
        colWidths=[_CONTENT_W],
    )
    confidential.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _NAVY),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )

    return [
        Spacer(1, 14),
        header,
        Spacer(1, 72),
        Paragraph("ENTERPRISE PENETRATION TEST REPORT", styles["badge_label"]),
        Spacer(1, 10),
        Paragraph("Security Assessment &amp; Evidence Audit", styles["cover_title"]),
        Spacer(1, 6),
        Paragraph(_esc(target), styles["cover_org"]),
        Spacer(1, 28),
        meta_table,
        Spacer(1, 48),
        confidential,
        NextPageTemplate("Content"),
        PageBreak(),
    ]


def _document_control_and_toc(
    styles: dict[str, ParagraphStyle], record: dict[str, Any], run_name: str, report_id: str
) -> list[Flowable]:
    story: list[Flowable] = [
        _section(styles, "Document Control & Table of Contents", toc_level=None),
        Spacer(1, 6),
    ]
    dc_rows = [
        [
            Paragraph("<b>Attribute</b>", styles["th"]),
            Paragraph("<b>Value</b>", styles["th"]),
            Paragraph("<b>Attribute</b>", styles["th"]),
            Paragraph("<b>Value</b>", styles["th"]),
        ],
        [
            Paragraph("Report ID", styles["td"]),
            Paragraph(_esc(report_id), styles["td_mono"]),
            Paragraph("Generated UTC", styles["td"]),
            Paragraph(_esc(datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")), styles["td"]),
        ],
        [
            Paragraph("Run ID", styles["td"]),
            Paragraph(_esc(run_name), styles["td_mono"]),
            Paragraph("Classification", styles["td"]),
            Paragraph("CONFIDENTIAL", styles["td"]),
        ],
        [
            Paragraph("Evidence Policy", styles["td"]),
            Paragraph("Sanitized Export (Tokens/Cookies Redacted)", styles["td"]),
            Paragraph("Integrity", styles["td"]),
            Paragraph("Dual SHA-256 (Original vs Sanitized)", styles["td"]),
        ],
    ]
    story.append(
        _styled_table(
            dc_rows,
            [_CONTENT_W * 0.18, _CONTENT_W * 0.32, _CONTENT_W * 0.18, _CONTENT_W * 0.32],
        )
    )
    story.append(Spacer(1, 14))
    story.append(Paragraph("Table of Contents", styles["subsection"]))
    story.append(Spacer(1, 4))

    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(
            fontName=_SANS_BOLD,
            fontSize=10,
            name="TOCHeading1",
            leftIndent=4,
            firstLineIndent=0,
            spaceBefore=4,
            leading=13,
            textColor=_NAVY,
        ),
        ParagraphStyle(
            fontName=_SANS,
            fontSize=9,
            name="TOCHeading2",
            leftIndent=18,
            firstLineIndent=0,
            spaceBefore=1,
            leading=12,
            textColor=_TEXT,
        ),
    ]
    toc.dotsMinLevel = 0
    story.append(toc)
    story.append(PageBreak())
    return story


def _severity_bar_chart(counts: dict[str, int]) -> Drawing:
    """Vector chart of findings by severity."""
    d = Drawing(float(_CONTENT_W), 115)
    d.add(Rect(0, 0, float(_CONTENT_W), 115, fillColor=_LIGHT_BG, strokeColor=_BORDER, strokeWidth=0.5))
    d.add(String(12, 98, "Findings by Severity", fontName=_SANS_BOLD, fontSize=9, fillColor=_NAVY))

    chart = VerticalBarChart()
    chart.x = 36
    chart.y = 20
    chart.height = 68
    chart.width = float(_CONTENT_W) - 56
    vals = [counts.get(k, 0) for k in _SEVERITY_ORDER]
    chart.data = [vals]
    chart.categoryAxis.categoryNames = [k.title() for k in _SEVERITY_ORDER]
    chart.categoryAxis.labels.fontName = _SANS_BOLD
    chart.categoryAxis.labels.fontSize = 7.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max([*vals, 1]) + 1
    chart.valueAxis.valueStep = max(1, (max([*vals, 1]) + 1) // 4)
    chart.valueAxis.labels.fontName = _SANS
    chart.valueAxis.labels.fontSize = 7.5
    chart.bars[0].fillColor = _NAVY
    for idx, k in enumerate(_SEVERITY_ORDER):
        chart.bars[(0, idx)].fillColor = _SEVERITY_COLORS[k]
    d.add(chart)
    return d


def _coverage_bar_chart(scan_matrix: list[dict[str, Any]]) -> Drawing:
    """Vector horizontal bar chart of configured vs executed routines per category."""
    d = Drawing(float(_CONTENT_W), 150)
    d.add(Rect(0, 0, float(_CONTENT_W), 150, fillColor=_LIGHT_BG, strokeColor=_BORDER, strokeWidth=0.5))
    d.add(
        String(
            12,
            133,
            "Assessment Coverage: Executed vs Configured Routines by Category",
            fontName=_SANS_BOLD,
            fontSize=9,
            fillColor=_NAVY,
        )
    )
    chart = HorizontalBarChart()
    chart.x = 135
    chart.y = 18
    chart.height = 105
    chart.width = float(_CONTENT_W) - 155
    labels = [str(m.get("category_name") or m.get("category_key") or "")[:24] for m in scan_matrix]
    executed = [int(m.get("executed_checks") or 0) for m in scan_matrix]
    configured = [int(m.get("configured_checks") or 0) for m in scan_matrix]
    chart.data = [executed, configured]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontName = _SANS
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max([*configured, 5]) + 2
    chart.valueAxis.labels.fontName = _SANS
    chart.valueAxis.labels.fontSize = 7
    chart.bars[0].fillColor = _ACCENT_BLUE
    chart.bars[1].fillColor = _BORDER
    d.add(chart)
    return d


def _kpi_cards(styles: dict[str, ParagraphStyle], items: list[tuple[str, str, Any]]) -> Table:
    cells = [
        [
            Paragraph(_esc(val), ParagraphStyle(f"Kpi{i}", parent=styles["count"], textColor=col)),
            Paragraph(_esc(lbl.upper()), styles["count_label"]),
        ]
        for i, (lbl, val, col) in enumerate(items)
    ]
    col_w = _CONTENT_W / len(items)
    tbl = Table([cells], colWidths=[col_w] * len(items))
    style = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
        ("BACKGROUND", (0, 0), (-1, -1), _LIGHT_BG),
    ]
    for i, (_, _, col) in enumerate(items):
        style.append(("LINEABOVE", (i, 0), (i, 0), 3, col))
    tbl.setStyle(TableStyle(style))
    return tbl


def _executive_summary_flowables(
    styles: dict[str, ParagraphStyle],
    record: dict[str, Any],
    vulns: list[dict[str, Any]],
    counts: dict[str, int],
) -> list[Flowable]:
    verified_cnt = sum(1 for v in vulns if is_confirmed_finding(v))
    unconfirmed_cnt = len(vulns) - verified_cnt
    cov_pct = record.get("category_coverage_percent", 0)
    cand_pct = record.get("candidate_completion_percent", 0)

    story: list[Flowable] = [
        _section(styles, "1. Executive Summary & Risk Posture"),
        Spacer(1, 6),
        _kpi_cards(
            styles,
            [
                ("Total Findings", str(len(vulns)), _NAVY),
                ("Verified Vulns", str(verified_cnt), _VERIFIED_GREEN),
                ("Unconfirmed / Cand", str(unconfirmed_cnt), _UNCONFIRMED_AMBER),
                ("Category Coverage", f"{cov_pct}%", _ACCENT_BLUE),
                ("Candidate Completion", f"{cand_pct}%", _SLATE_BLUE),
            ],
        ),
        Spacer(1, 8),
        _kpi_cards(
            styles,
            [(k.upper(), str(counts.get(k, 0)), _SEVERITY_COLORS[k]) for k in ("critical", "high", "medium", "low", "info")],
        ),
        Spacer(1, 10),
        _severity_bar_chart(counts),
        Spacer(1, 8),
    ]

    cov_sum = record.get("coverage_summary") or {}
    exec_note = (
        f"<b>Evidence Classification Notice:</b> Of {len(vulns)} recorded finding(s), "
        f"<b>{verified_cnt}</b> satisfied strict exploit verification and <b>{unconfirmed_cnt}</b> "
        f"remain unconfirmed/candidate observations requiring manual or deeper verification. "
        f"Category coverage was <b>{cov_sum.get('categories_tested', 0)}/{cov_sum.get('categories_total', len(record.get('scan_matrix', [])))}</b> "
        f"categories ({cov_sum.get('executed_routines', 0)}/{cov_sum.get('configured_routines', 0)} configured routines). "
        "Zero findings in untested categories do NOT constitute evidence of security."
    )
    story.append(Paragraph(exec_note, styles["callout"]))

    scan_results = record.get("scan_results")
    if isinstance(scan_results, dict):
        summary = scan_results.get("executive_summary")
        if isinstance(summary, str) and summary.strip():
            story.extend(_markdown_flowables(_strip_leading_heading(summary), styles))
    return story


def _scope_and_limitations_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any]
) -> list[Flowable]:
    story: list[Flowable] = [
        Spacer(1, 10),
        _section(styles, "2. Authorized Scope, Methodology & Limitations"),
        Spacer(1, 6),
    ]
    scan_mode = str(record.get("scan_mode") or "deep").lower()
    mode_policy = {
        "quick": "Quick Scan prioritizes high-signal surface checks and GAP-1 top candidates within a bounded turn budget; non-scheduled categories are explicitly marked NOT TESTED.",
        "standard": "Standard Scan expands active probing across applicable web vulnerability classes within the configured budget.",
        "deep": "Deep Scan targets all applicable and authorized categories within the configured turn budget.",
    }.get(scan_mode, f"Scan mode '{scan_mode}' executed under authorized scope enforcement.")

    story.append(
        Paragraph(
            f"<b>Target Scope:</b> {_esc(record.get('target_url') or primary_target(record) or 'Authorized Target')}<br/>"
            f"<b>Scan Policy ({_esc(scan_mode.upper())}):</b> {_esc(mode_policy)}<br/>"
            f"<b>Assessment Limitations:</b> Untested categories reflect budget/prioritization boundaries and must not be interpreted as passed controls. "
            "Distributed exports redact live cookies, bearer tokens, and credentials while preserving both original and sanitized SHA-256 digests.",
            styles["body"],
        )
    )

    open_ports = record.get("open_ports", [])
    if open_ports:
        story.append(_subsection(styles, "2.1 Port & Environmental Scope Inventory"))
        rows: list[list[Flowable]] = [
            [
                Paragraph("<b>Port / Proto</b>", styles["th"]),
                Paragraph("<b>Service &amp; Fingerprint</b>", styles["th"]),
                Paragraph("<b>Scope</b>", styles["th"]),
                Paragraph("<b>Confidence</b>", styles["th"]),
            ]
        ]
        for p in open_ports:
            p_port = p.get("port")
            p_proto = str(p.get("protocol", "tcp")).upper()
            is_env = not p.get("in_scope", True) or p.get("scope") == "environmental"
            if is_env:
                serv_desc = "Unfingerprinted TCP Listener (Out of Scope)"
                conf = "UNCONFIRMED"
                scope_desc = "Environmental"
            else:
                fp = p.get("service_fingerprint") or "HTTP Web Service"
                serv_desc = f"HTTP Web Service ({fp})"
                conf = "CONFIRMED"
                scope_desc = "Target Scope"
            rows.append(
                [
                    Paragraph(f"Port {p_port}/{p_proto}", styles["td"]),
                    Paragraph(_esc(serv_desc), styles["td"]),
                    Paragraph(_esc(scope_desc), styles["td"]),
                    Paragraph(f"<b>{_esc(conf)}</b>", styles["td"]),
                ]
            )
        story.append(
            _styled_table(
                rows, [_CONTENT_W * 0.16, _CONTENT_W * 0.48, _CONTENT_W * 0.18, _CONTENT_W * 0.18]
            )
        )

    scan_results = record.get("scan_results")
    if isinstance(scan_results, dict):
        meth = scan_results.get("methodology")
        if isinstance(meth, str) and meth.strip():
            story.append(_subsection(styles, "2.2 Assessment Methodology"))
            story.extend(_markdown_flowables(_strip_leading_heading(meth), styles))
    return story


def _coverage_matrix_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any]
) -> list[Flowable]:
    scan_matrix = record.get("scan_matrix", [])
    story: list[Flowable] = [
        Spacer(1, 10),
        _section(styles, "3. Assessment Coverage Matrix"),
        Spacer(1, 6),
    ]
    if not scan_matrix:
        story.append(Paragraph("No category coverage matrix was recorded for this run.", styles["body"]))
        return story

    cov_sum = record.get("coverage_summary") or {}
    story.append(
        Paragraph(
            f"<b>Configured Routines:</b> {cov_sum.get('configured_routines', 0)}  |  "
            f"<b>Applicable:</b> {cov_sum.get('applicable_routines', 0)}  |  "
            f"<b>Scheduled:</b> {cov_sum.get('scheduled_routines', 0)}  |  "
            f"<b>Executed/Completed:</b> {cov_sum.get('executed_routines', 0)}  |  "
            f"<b>Categories Tested:</b> {cov_sum.get('categories_tested', 0)}/{cov_sum.get('categories_total', len(scan_matrix))}",
            styles["body"],
        )
    )
    story.append(_coverage_bar_chart(scan_matrix))
    story.append(Spacer(1, 8))

    rows: list[list[Flowable]] = [
        [
            Paragraph("<b>Category</b>", styles["th"]),
            Paragraph("<b>Status</b>", styles["th"]),
            Paragraph("<b>Cfg</b>", styles["th"]),
            Paragraph("<b>App</b>", styles["th"]),
            Paragraph("<b>Exec</b>", styles["th"]),
            Paragraph("<b>Find</b>", styles["th"]),
            Paragraph("<b>Coverage / Skip Rationale</b>", styles["th"]),
        ]
    ]
    for m in scan_matrix:
        rows.append(
            [
                Paragraph(_esc(m.get("category_name") or m.get("category_key") or ""), styles["td"]),
                Paragraph(f"<b>{_esc(m.get('status') or 'NOT TESTED')}</b>", styles["td"]),
                Paragraph(str(m.get("configured_checks", 0)), styles["td"]),
                Paragraph(str(m.get("applicable_checks", m.get("configured_checks", 0))), styles["td"]),
                Paragraph(str(m.get("executed_checks", 0)), styles["td"]),
                Paragraph(str(m.get("findings_count", 0)), styles["td"]),
                Paragraph(_esc(m.get("skip_reason") or "Executed per policy"), styles["small"]),
            ]
        )
    story.append(
        _styled_table(
            rows,
            [
                _CONTENT_W * 0.19,
                _CONTENT_W * 0.22,
                _CONTENT_W * 0.055,
                _CONTENT_W * 0.055,
                _CONTENT_W * 0.07,
                _CONTENT_W * 0.06,
                _CONTENT_W * 0.35,
            ],
        )
    )
    return story


def _findings_summary_and_roadmap(
    styles: dict[str, ParagraphStyle], vulns: list[dict[str, Any]]
) -> list[Flowable]:
    story: list[Flowable] = [
        PageBreak(),
        _section(styles, "4. Findings Summary & Remediation Roadmap"),
        Spacer(1, 6),
    ]
    if not vulns:
        story.append(
            Paragraph(
                "No vulnerability findings or security observations were recorded for this assessment.",
                styles["body"],
            )
        )
        return story

    rows: list[list[Flowable]] = [
        [
            Paragraph("<b>ID</b>", styles["th"]),
            Paragraph("<b>Title &amp; Location</b>", styles["th"]),
            Paragraph("<b>Sev / CVSS</b>", styles["th"]),
            Paragraph("<b>Verification</b>", styles["th"]),
            Paragraph("<b>Remediation Priority</b>", styles["th"]),
        ]
    ]
    for idx, raw_v in enumerate(vulns, start=1):
        v = sanitize_finding_for_export(raw_v)
        sev = _normalize_severity(v.get("severity")).title()
        cvss = v.get("cvss_score") if v.get("cvss_score") is not None else v.get("cvss")
        ver_state = str(v.get("verification_state") or "unconfirmed").upper()
        loc = v.get("location") or v.get("endpoint") or "/"
        rem = v.get("remediation_summary") or "Apply vendor hardening / input validation."
        rows.append(
            [
                Paragraph(_esc(v.get("id") or f"F-{idx}"), styles["td_mono"]),
                Paragraph(f"<b>{_esc(v.get('title') or 'Untitled')}</b><br/><font color='#64748B'>{_esc(loc)}</font>", styles["td"]),
                Paragraph(f"<b>{sev}</b><br/>CVSS: {_esc(cvss if cvss is not None else 'n/a')}", styles["td"]),
                Paragraph(f"<b>{_esc(ver_state)}</b>", styles["td"]),
                Paragraph(_esc(str(rem)[:160]), styles["small"]),
            ]
        )
    story.append(
        _styled_table(
            rows,
            [_CONTENT_W * 0.11, _CONTENT_W * 0.32, _CONTENT_W * 0.13, _CONTENT_W * 0.16, _CONTENT_W * 0.28],
        )
    )
    return story


def _finding_flowables(
    styles: dict[str, ParagraphStyle], index: int, raw_vuln: dict[str, Any]
) -> list[Flowable]:
    vuln = sanitize_finding_for_export(raw_vuln)
    title = vuln.get("title") or "Untitled finding"
    severity = _normalize_severity(vuln.get("severity"))
    ver_state = str(vuln.get("verification_state") or "unconfirmed").strip().lower()
    is_ver = is_confirmed_finding(vuln)

    cvss_val = vuln.get("cvss_score") if vuln.get("cvss_score") is not None else vuln.get("cvss")
    meta_bits = []
    if cvss_val is not None:
        meta_bits.append(f"<b>CVSS</b> {_esc(cvss_val)}")
    for key in ("cwe_id", "owasp_category", "target", "location", "endpoint", "method"):
        if vuln.get(key):
            meta_bits.append(f"<b>{key.replace('_', ' ').title()}</b> {_esc(vuln.get(key))}")

    ver_badge = _pill_badge(
        styles,
        "VERIFIED" if is_ver else ver_state.upper(),
        _VERIFIED_GREEN if is_ver else _UNCONFIRMED_AMBER,
    )
    badge_row = Table(
        [[_severity_badge(styles, severity), ver_badge]],
        colWidths=[78, 120],
    )
    badge_row.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    badge_row.hAlign = "LEFT"

    header: list[Flowable] = [
        Paragraph(f"{index}. {_esc(title)}", styles["finding"]),
        Spacer(1, 3),
        badge_row,
        Spacer(1, 3),
    ]
    if meta_bits:
        header.append(Paragraph(" &nbsp;|&nbsp; ".join(meta_bits), styles["meta_inline"]))
    if vuln.get("scoring_stage"):
        header.append(
            Paragraph(f"<b>Scoring Provenance:</b> {_esc(vuln.get('scoring_stage'))}", styles["meta_inline"])
        )
    if vuln.get("verification_rationale"):
        header.append(
            Paragraph(
                f"<b>Verification Rationale:</b> {_esc(vuln.get('verification_rationale'))}",
                styles["meta_inline"],
            )
        )

    orig_h = vuln.get("original_evidence_hash") or vuln.get("evidence_hash")
    san_h = vuln.get("sanitized_export_hash")
    if orig_h or san_h:
        header.append(
            Paragraph(
                f"<b>Original Evidence SHA-256:</b> <font face='{_MONO}'>{_esc(orig_h or 'n/a')}</font><br/>"
                f"<b>Sanitized Export SHA-256:</b> <font face='{_MONO}'>{_esc(san_h or 'n/a')}</font>",
                styles["small_muted"],
            )
        )

    story: list[Flowable] = [KeepTogether(header)]
    # AI-Generated Explanation vs Sanitized Evidence
    story.extend(_field_block(styles, "AI-Generated Analysis — Description", vuln.get("description")))
    story.extend(_field_block(styles, "AI-Generated Analysis — Potential Impact", vuln.get("impact")))
    story.extend(_field_block(styles, "Technical Analysis", vuln.get("technical_analysis")))
    story.extend(_field_block(styles, "Proof of Concept", vuln.get("poc_description")))

    poc_script = sanitize_sensitive_report_text(_strip_code_fence(vuln.get("poc_script_code")))
    story.extend(_field_block(styles, "PoC Script (Sanitized)", poc_script, code=True))

    req_ev = vuln.get("reproducible_request")
    resp_ev = vuln.get("reproducible_response") or vuln.get("verification_response")
    raw_ev = vuln.get("evidence_snippet") or vuln.get("evidence")
    if req_ev:
        story.extend(_field_block(styles, "Verified Evidence — Request (Sanitized)", req_ev, code=True))
    if resp_ev:
        story.extend(_field_block(styles, "Verified Evidence — Response (Sanitized)", resp_ev, code=True))
    elif raw_ev:
        story.extend(_field_block(styles, "Recorded Evidence (Sanitized)", raw_ev, code=True))

    remediation = vuln.get("remediation_steps") or vuln.get("remediation_summary")
    if isinstance(remediation, list):
        remediation = "\n".join(f"- {step}" for step in remediation)
    story.extend(_field_block(styles, "Remediation Guidance", remediation))
    story.append(Spacer(1, 12))
    return story


def _component_analysis_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any]
) -> list[Flowable]:
    components = record.get("components") or []
    story: list[Flowable] = [
        Spacer(1, 8),
        _section(styles, "6. Component & Technology Stack Analysis"),
        Spacer(1, 6),
        Paragraph(
            f"<b>Observed Technology Stack:</b> {_esc(record.get('tech_stack') or 'generic_web')}",
            styles["body"],
        ),
    ]
    if not components:
        story.append(
            Paragraph(
                "No third-party software components with verified version signatures were recorded.",
                styles["body"],
            )
        )
        return story

    rows: list[list[Flowable]] = [
        [
            Paragraph("<b>Library</b>", styles["th"]),
            Paragraph("<b>Version</b>", styles["th"]),
            Paragraph("<b>CVSS</b>", styles["th"]),
            Paragraph("<b>Known CVEs</b>", styles["th"]),
            Paragraph("<b>Source &amp; Remediation</b>", styles["th"]),
        ]
    ]
    for c in components:
        cves = ", ".join(c.get("cves") or []) or "None mapped"
        rows.append(
            [
                Paragraph(f"<b>{_esc(c.get('library', ''))}</b>", styles["td"]),
                Paragraph(_esc(c.get("version", "")), styles["td_mono"]),
                Paragraph(_esc(c.get("cvss", "n/a")), styles["td"]),
                Paragraph(_esc(cves), styles["small"]),
                Paragraph(
                    f"{_esc(c.get('source_file', ''))}<br/><font color='#64748B'>{_esc(c.get('remediation', ''))}</font>",
                    styles["small"],
                ),
            ]
        )
    story.append(
        _styled_table(
            rows,
            [_CONTENT_W * 0.14, _CONTENT_W * 0.10, _CONTENT_W * 0.08, _CONTENT_W * 0.24, _CONTENT_W * 0.44],
        )
    )
    return story


def _gap_research_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any]
) -> list[Flowable]:
    story: list[Flowable] = [
        Spacer(1, 10),
        _section(styles, "7. GAP-1 & GAP-2 Research Telemetry"),
        Spacer(1, 6),
    ]
    acct = record.get("candidate_accounting") or {}
    story.append(_subsection(styles, "7.1 GAP-1 Candidate Prioritization & Accounting"))
    story.append(
        Paragraph(
            "GAP-1 scores and prioritizes candidate attack vectors prior to active execution. "
            "Candidate-to-probe associations reflect all candidate records linked to execution tools, "
            "whereas unique tool invocations count distinct tool call IDs.",
            styles["body"],
        )
    )
    acct_rows = [
        [Paragraph("<b>Metric</b>", styles["th"]), Paragraph("<b>Count</b>", styles["th"]), Paragraph("<b>Metric</b>", styles["th"]), Paragraph("<b>Count</b>", styles["th"])],
        [Paragraph("Identified Candidates", styles["td"]), Paragraph(str(acct.get("identified", len(record.get("candidates", [])))), styles["td"]), Paragraph("Unique Tool Invocations", styles["td"]), Paragraph(str(acct.get("unique_tool_invocations", 0)), styles["td"])],
        [Paragraph("Dispatched Candidates", styles["td"]), Paragraph(str(acct.get("dispatched", 0)), styles["td"]), Paragraph("Candidate-Probe Assoc.", styles["td"]), Paragraph(str(acct.get("candidate_to_probe_associations", 0)), styles["td"])],
        [Paragraph("Validated Observations", styles["td"]), Paragraph(str(acct.get("validated_observations", 0)), styles["td"]), Paragraph("Verified Vulnerabilities", styles["td"]), Paragraph(str(acct.get("verified_vulnerabilities", 0)), styles["td"])],
        [Paragraph("Ruled Out", styles["td"]), Paragraph(str(acct.get("ruled_out", 0)), styles["td"]), Paragraph("Abandoned / Blocked", styles["td"]), Paragraph(f"{acct.get('abandoned', 0)} / {acct.get('blocked', 0)}", styles["td"])],
    ]
    story.append(_styled_table(acct_rows, [_CONTENT_W * 0.30, _CONTENT_W * 0.20, _CONTENT_W * 0.30, _CONTENT_W * 0.20]))
    story.append(Spacer(1, 8))

    story.append(_subsection(styles, "7.2 GAP-2 Bounded Decision Pivoting"))
    pivots = int(record.get("gap2_pivots") or record.get("pivots") or 0)
    pivot_events = record.get("pivot_events") or []
    story.append(
        Paragraph(
            f"<b>Executed GAP-2 Pivots:</b> {pivots}. "
            + (
                "No bounded adaptive pivots were triggered during this assessment; all candidate state transitions completed without pivot redirection."
                if pivots == 0
                else f"{pivots} genuine bounded pivot event(s) were executed and verified."
            ),
            styles["body"],
        )
    )
    if pivot_events:
        p_rows: list[list[Flowable]] = [
            [Paragraph("<b>From Candidate</b>", styles["th"]), Paragraph("<b>To Candidate</b>", styles["th"]), Paragraph("<b>Trigger / Reason</b>", styles["th"])]
        ]
        for p in pivot_events[:25]:
            if isinstance(p, dict):
                p_rows.append(
                    [
                        Paragraph(_esc(p.get("from_candidate") or p.get("candidate_id") or ""), styles["td_mono"]),
                        Paragraph(_esc(p.get("next_candidate") or p.get("to_candidate") or ""), styles["td_mono"]),
                        Paragraph(_esc(p.get("reason") or p.get("trigger") or "GAP-2 pivot"), styles["small"]),
                    ]
                )
        if len(p_rows) > 1:
            story.append(_styled_table(p_rows, [_CONTENT_W * 0.28, _CONTENT_W * 0.28, _CONTENT_W * 0.44]))
    return story


def _ai_execution_stats_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any]
) -> list[Flowable]:
    story: list[Flowable] = [
        Spacer(1, 10),
        _section(styles, "8. AI Execution & Provider Fallback Statistics"),
        Spacer(1, 6),
    ]
    api_sum = record.get("api_requests_summary") or {}
    fb = record.get("fallback_stats") or {}
    active_s = record.get("active_duration_seconds") or record.get("duration_seconds")
    wall_s = record.get("wall_clock_duration_seconds") or record.get("elapsed_seconds")
    switches = record.get("provider_switches") or []
    buckets = fb.get("buckets") or []
    daily_ex = sum(1 for b in buckets if isinstance(b, dict) and b.get("daily_exhausted"))

    rows = [
        [Paragraph("<b>Execution Metric</b>", styles["th"]), Paragraph("<b>Observed Value</b>", styles["th"]), Paragraph("<b>Provider / Token Metric</b>", styles["th"]), Paragraph("<b>Observed Value</b>", styles["th"])],
        [Paragraph("Total API Attempts", styles["td"]), Paragraph(str(api_sum.get("total_attempts", 0)), styles["td"]), Paragraph("Input Tokens", styles["td"]), Paragraph(f"{int(api_sum.get('input_tokens', 0)):,}", styles["td"])],
        [Paragraph("Successful / Failed", styles["td"]), Paragraph(f"{api_sum.get('successful', 0)} / {api_sum.get('failed', 0)}", styles["td"]), Paragraph("Output Tokens", styles["td"]), Paragraph(f"{int(api_sum.get('output_tokens', 0)):,}", styles["td"])],
        [Paragraph("SDK Retries", styles["td"]), Paragraph(str(api_sum.get("retried", 0)), styles["td"]), Paragraph("Cached Tokens", styles["td"]), Paragraph(f"{int(api_sum.get('cached_tokens', 0)):,}", styles["td"])],
        [Paragraph("Active Duration", styles["td"]), Paragraph(_duration(None, None, active_s), styles["td"]), Paragraph("Daily Quota Exhaustions", styles["td"]), Paragraph(str(daily_ex), styles["td"])],
        [Paragraph("Wall-Clock Elapsed", styles["td"]), Paragraph(_duration(None, None, wall_s), styles["td"]), Paragraph("Provider/Model Switches", styles["td"]), Paragraph(str(len(switches)), styles["td"])],
        [Paragraph("Primary Route", styles["td"]), Paragraph(_esc(fb.get("primary_model") or record.get("model") or "n/a"), styles["small"]), Paragraph("Active Route", styles["td"]), Paragraph(_esc(fb.get("active_model") or record.get("active_model") or "n/a"), styles["small"])],
    ]
    story.append(_styled_table(rows, [_CONTENT_W * 0.24, _CONTENT_W * 0.26, _CONTENT_W * 0.24, _CONTENT_W * 0.26]))
    return story


def _conclusion_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any], vulns: list[dict[str, Any]]
) -> list[Flowable]:
    verified_cnt = sum(1 for v in vulns if is_confirmed_finding(v))
    status = str(record.get("status") or "completed").upper()
    story: list[Flowable] = [
        Spacer(1, 10),
        _section(styles, "9. Conclusion"),
        Spacer(1, 6),
        Paragraph(
            f"Assessment <b>{_esc(record.get('run_id') or record.get('run_name') or 'run')}</b> concluded with status "
            f"<b>{_esc(status)}</b> ({_esc(record.get('turns_consumed', 0))}/{_esc(record.get('configured_turn_limit', 0))} turns). "
            f"A total of <b>{len(vulns)}</b> finding(s) were recorded, of which <b>{verified_cnt}</b> achieved active exploit verification. "
            "All remaining unconfirmed/candidate observations and untested coverage categories should be prioritized for follow-up remediation or deeper testing.",
            styles["body"],
        ),
    ]
    scan_results = record.get("scan_results")
    if isinstance(scan_results, dict):
        rec_txt = scan_results.get("recommendations")
        if isinstance(rec_txt, str) and rec_txt.strip():
            story.append(_subsection(styles, "9.1 Strategic Recommendations"))
            story.extend(_markdown_flowables(_strip_leading_heading(rec_txt), styles))
    return story


def generate_report_pdf(run_dir: Path, run_data: dict[str, Any] | None = None) -> bytes:
    """Render an enterprise-grade, multi-section PDF report for ``run_dir``."""
    from strix.report.reconciliation import reconcile_all

    if run_data is not None:
        record = reconcile_all(dict(run_data), run_dir=run_dir if run_dir.is_dir() else None)
    else:
        record = read_run_summary(run_dir)
        record = reconcile_all(record, run_dir=run_dir)

    vulns = [v for v in (record.get("findings") or read_vulnerabilities(run_dir)) if isinstance(v, dict)]
    counts = _severity_counts(vulns)
    run_name = str(record.get("run_name") or record.get("run_id") or run_dir.name)
    report_id = f"AIVAPT-{run_name}".upper()

    styles = _styles()
    buffer = BytesIO()
    doc = _EnterpriseDocTemplate(
        buffer,
        run_name=run_name,
        report_id=report_id,
        pagesize=A4,
        title="AI-VAPT Security Assessment Report",
        author="AI-VAPT 1.0 Platform",
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=22 * mm,
        bottomMargin=20 * mm,
    )

    story: list[Flowable] = []
    story.extend(_cover(styles, record, run_name, report_id))
    story.extend(_document_control_and_toc(styles, record, run_name, report_id))
    story.extend(_executive_summary_flowables(styles, record, vulns, counts))
    story.extend(_scope_and_limitations_flowables(styles, record))
    story.extend(_coverage_matrix_flowables(styles, record))
    story.extend(_findings_summary_and_roadmap(styles, vulns))

    story.append(Spacer(1, 10))
    story.append(_section(styles, "5. Detailed Findings & Sanitized Evidence"))
    story.append(Spacer(1, 6))
    if vulns:
        for index, vuln in enumerate(vulns, start=1):
            story.extend(_finding_flowables(styles, index, vuln))
    else:
        story.append(Paragraph("No findings were recorded for this run.", styles["body"]))

    story.extend(_component_analysis_flowables(styles, record))
    story.extend(_gap_research_flowables(styles, record))
    story.extend(_ai_execution_stats_flowables(styles, record))
    story.extend(_conclusion_flowables(styles, record, vulns))

    doc.multiBuild(story, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()


def generate_password() -> str:
    """Return a >=20 character URL-safe password from a CSPRNG."""
    return secrets.token_urlsafe(16)


def encrypt_pdf(pdf_bytes: bytes, password: str) -> bytes:
    """Encrypt a PDF with AES-256 using ``password`` as the user password."""
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.encrypt(user_password=password, algorithm="AES-256")
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def build_encrypted_report(run_dir: Path) -> tuple[bytes, str, str]:
    """Build, encrypt, and name the report. Returns (pdf_bytes, password, filename)."""
    record = read_run_summary(run_dir)
    run_name = str(record.get("run_name") or run_dir.name)
    pdf_bytes = generate_report_pdf(run_dir)
    password = generate_password()
    encrypted = encrypt_pdf(pdf_bytes, password)
    filename = f"ai-vapt-report-{run_name}.pdf"
    return encrypted, password, filename


__all__ = [
    "build_encrypted_report",
    "encrypt_pdf",
    "generate_password",
    "generate_report_pdf",
    "is_confirmed_finding",
]
