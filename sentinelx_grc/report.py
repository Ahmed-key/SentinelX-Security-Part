"""PDF incident risk report: ATT&CK, controls, 5x5 risk matrix, triage queue, playbook and evidence.

Every value that came from an upload goes through ``sanitize.safe_text`` (control characters removed, length
bounded, markup escaped) and IP addresses are masked by default. The report states what it does not know:
its status banner, the evidence tag of every framework reference and the "what flows cannot tell you" table
are generated from the mapping files, not typed here.

Presentation only: a dark cover page, a contents page and numbered sections that each start on their own page,
with a running header naming the section and a footer numbering the pages. Every number still comes from
``risk.score_incidents`` and the mapping files; nothing is recomputed here.

CLI:  python -m sentinelx_grc.report --incidents incidents.csv --out report.pdf
      python -m sentinelx_grc.report --demo --out demo_report.pdf
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import BinaryIO

import pandas as pd
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from . import risk
from .sanitize import mask_ip, safe_text

PACKAGE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = PACKAGE_DIR / "controls_catalog.json"
DEFAULT_VERIFICATION = PACKAGE_DIR.parent / "docs" / "grc" / "verification_mitre.json"

# ---- design tokens: dark navy identity, cyan/amber/red accents, one colour per risk level ----------------
LEVEL_COLORS = {"Low": "#2f7f6b", "Medium": "#d9a13a", "High": "#d4622a", "Critical": "#9b1c24"}
LEVEL_TEXT = {"Low": "#ffffff", "Medium": "#241a06", "High": "#ffffff", "Critical": "#ffffff"}
LEVEL_ORDER = ("Critical", "High", "Medium", "Low")

NAVY = colors.HexColor("#0b1f33")
NAVY_DEEP = colors.HexColor("#071523")
NAVY_SOFT = colors.HexColor("#16344f")
CYAN = colors.HexColor("#0fb2c6")
CYAN_INK = colors.HexColor("#0a7d8c")
AMBER = colors.HexColor("#c07a14")
AMBER_INK = colors.HexColor("#8a5a05")
AMBER_BG = colors.HexColor("#fdf6e7")
RED_INK = colors.HexColor("#a02318")
RED_BG = colors.HexColor("#fbefed")
TEAL_INK = colors.HexColor("#1d6a58")
TEAL_BG = colors.HexColor("#eaf4f1")
INK = colors.HexColor("#1b2a38")
BODY_INK = colors.HexColor("#26384a")
MUTED = colors.HexColor("#5a6b7b")
ZEBRA = colors.HexColor("#f6f9fb")
RULE = colors.HexColor("#dae2ea")
WHITE = colors.white

PAGE_W = A4[0] - 36 * mm
TOP_BAND = 12 * mm


def hexval(color: colors.Color) -> str:
    return "#" + color.hexval().replace("0x", "")[-6:]


def esc(value: object, max_len: int = 400) -> str:
    """Markup-safe, bounded, Latin-1 text (the built-in PDF fonts cannot draw other scripts)."""
    text = safe_text(value, max_len=max_len, escape=True)
    return text.encode("latin-1", "replace").decode("latin-1")


def _tint(hex_color: str, amount: float) -> colors.Color:
    base = colors.HexColor(hex_color)
    return colors.Color(base.red + (1 - base.red) * amount, base.green + (1 - base.green) * amount,
                        base.blue + (1 - base.blue) * amount)


def _mix(color: colors.Color, other: colors.Color, amount: float) -> colors.Color:
    return colors.Color(color.red + (other.red - color.red) * amount,
                        color.green + (other.green - color.green) * amount,
                        color.blue + (other.blue - color.blue) * amount)


def _styles() -> dict[str, ParagraphStyle]:
    sheet = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=sheet["BodyText"], fontName="Helvetica", fontSize=9, leading=13.4,
                          textColor=BODY_INK, alignment=TA_LEFT)
    return {
        "body": body,
        "lede": ParagraphStyle("lede", parent=body, fontSize=9.4, leading=14.6, textColor=colors.HexColor("#33465a")),
        "small": ParagraphStyle("small", parent=body, fontSize=7.6, leading=10.8, textColor=MUTED),
        "tiny": ParagraphStyle("tiny", parent=body, fontSize=6.4, leading=8.6, textColor=MUTED),
        "label": ParagraphStyle("label", parent=body, fontName="Helvetica-Bold", fontSize=6.2, leading=8.4,
                                textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=body, fontSize=7.3, leading=9.7, textColor=INK),
        "cellb": ParagraphStyle("cellb", parent=body, fontName="Helvetica-Bold", fontSize=7.3, leading=9.7),
        "cellc": ParagraphStyle("cellc", parent=body, fontSize=7.3, leading=9.7, alignment=TA_CENTER),
        "cellbc": ParagraphStyle("cellbc", parent=body, fontName="Helvetica-Bold", fontSize=7.3, leading=9.7,
                                 alignment=TA_CENTER),
        "cells": ParagraphStyle("cells", parent=body, fontSize=7.1, leading=9.5, textColor=BODY_INK),
        "whitebold": ParagraphStyle("whitebold", parent=body, fontName="Helvetica-Bold", fontSize=7.1, leading=9.5,
                                    textColor=WHITE),
        "head": ParagraphStyle("head", parent=body, fontName="Helvetica-Bold", fontSize=6.8, leading=8.6,
                               textColor=WHITE),
        "headc": ParagraphStyle("headc", parent=body, fontName="Helvetica-Bold", fontSize=6.8, leading=8.6,
                                textColor=WHITE, alignment=TA_CENTER),
        "h1": ParagraphStyle("h1", parent=body, fontName="Helvetica-Bold", fontSize=16.5, leading=19.5,
                             textColor=NAVY),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=9.6, leading=12.4,
                             textColor=NAVY, spaceBefore=8, spaceAfter=3, keepWithNext=1),
        "h3": ParagraphStyle("h3", parent=body, fontName="Helvetica-Bold", fontSize=6.4, leading=8.4,
                             textColor=CYAN_INK, spaceBefore=3, spaceAfter=1.5, keepWithNext=1),
        "kpi": ParagraphStyle("kpi", parent=body, fontName="Helvetica-Bold", fontSize=18, leading=21, textColor=NAVY),
        "kpil": ParagraphStyle("kpil", parent=body, fontName="Helvetica-Bold", fontSize=6.2, leading=8,
                               textColor=MUTED),
        "step": ParagraphStyle("step", parent=body, fontSize=8.0, leading=11.4, leftIndent=14,
                               firstLineIndent=-14, spaceAfter=2.4, textColor=BODY_INK),
        "cardtitle": ParagraphStyle("cardtitle", parent=body, fontName="Helvetica-Bold", fontSize=10.2,
                                    leading=12.4, textColor=WHITE),
        "cardmeta": ParagraphStyle("cardmeta", parent=body, fontName="Helvetica-Bold", fontSize=6.6, leading=8.6,
                                   textColor=WHITE, alignment=2),
    }


def _rule(accent: colors.Color = CYAN, width: float = PAGE_W) -> Drawing:
    drawing = Drawing(width, 6)
    drawing.add(Rect(0, 3.2, width, 0.5, fillColor=RULE, stroke=0))
    drawing.add(Rect(0, 2.2, 21 * mm, 2.4, fillColor=accent, stroke=0))
    return drawing


def _card(content, *, accent: colors.Color | None = None, bg: colors.Color = WHITE,
          border: colors.Color = RULE, width: float = PAGE_W, pad: tuple = (9, 9, 7, 7)) -> Table:
    """A bordered panel; `accent` paints a left stripe (callouts and limits)."""
    cell = content if isinstance(content, list) else [content]
    left, right, top, bottom = pad
    table = Table([[cell]], colWidths=[width])
    commands = [("BACKGROUND", (0, 0), (-1, -1), bg), ("BOX", (0, 0), (-1, -1), 0.5, border),
                ("LEFTPADDING", (0, 0), (-1, -1), left), ("RIGHTPADDING", (0, 0), (-1, -1), right),
                ("TOPPADDING", (0, 0), (-1, -1), top), ("BOTTOMPADDING", (0, 0), (-1, -1), bottom),
                ("VALIGN", (0, 0), (-1, -1), "TOP")]
    if accent is not None:
        commands.append(("LINEBEFORE", (0, 0), (0, -1), 2.6, accent))
    table.setStyle(TableStyle(commands))
    return table


def _grid(rows: list[list], widths_mm: list[float], *, header: bool = True, extra: list | None = None,
          zebra: bool = True, head_bg: colors.Color = NAVY) -> Table:
    table = Table(rows, colWidths=[w * mm for w in widths_mm], repeatRows=1 if header else 0)
    commands = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4.2), ("BOTTOMPADDING", (0, 0), (-1, -1), 4.2),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE)]
    if header:
        commands += [("BACKGROUND", (0, 0), (-1, 0), head_bg),
                     ("TOPPADDING", (0, 0), (-1, 0), 5.2), ("BOTTOMPADDING", (0, 0), (-1, 0), 5.2)]
    if zebra:
        for r in range(1 if header else 0, len(rows)):
            if (r % 2) == 0:
                commands.append(("BACKGROUND", (0, r), (-1, r), ZEBRA))
    table.setStyle(TableStyle(commands + (extra or [])))
    return table


def _head(labels: list[str], styles: dict, centered: list[int] | None = None) -> list:
    centered = centered or []
    return [Paragraph(esc(label), styles["headc"] if i in centered else styles["head"])
            for i, label in enumerate(labels)]


def _bar(value: float, maximum: float, width: float, height: float, color: colors.Color) -> Drawing:
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#e8eff5"), stroke=0))
    fraction = (float(value) / float(maximum)) if maximum else 0.0
    drawing.add(Rect(0, 0, max(width * fraction, 1.2), height, fillColor=color, stroke=0))
    return drawing


def _level_strip(level_counts: dict[str, int], width: float = PAGE_W, height: float = 34) -> Drawing:
    """One stacked bar of incidents per risk level, with a legend underneath."""
    drawing = Drawing(width, height)
    total = sum(level_counts.values()) or 1
    x = 0.0
    for name in LEVEL_ORDER:
        n = level_counts.get(name, 0)
        if not n:
            continue
        w = width * (n / total)
        drawing.add(Rect(x, 13, w, 15, fillColor=colors.HexColor(LEVEL_COLORS[name]), stroke=WHITE, strokeWidth=1.4))
        if w > 24:
            drawing.add(String(x + w / 2, 18, str(n), textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.8,
                               fillColor=colors.HexColor(LEVEL_TEXT[name])))
        x += w
    lx = 0.0
    for name in LEVEL_ORDER:
        drawing.add(Rect(lx, 2.4, 6, 6, fillColor=colors.HexColor(LEVEL_COLORS[name]), stroke=0))
        drawing.add(String(lx + 9, 4.2, f"{name} {level_counts.get(name, 0)}", fontName="Helvetica",
                           fontSize=6.8, fillColor=MUTED))
        lx = (LEVEL_ORDER.index(name) + 1) * (width / 4)
    return drawing


def _kpi_strip(items: list[tuple[str, str, str]], styles: dict, width: float = PAGE_W) -> Table:
    """Headline numbers in one bordered strip, each with its own accent underline."""
    values = [Paragraph(f'<font color="{hexval(accent)}"><b>{esc(value, 40)}</b></font>', styles["kpi"])
              for value, _, accent in items]
    labels = [Paragraph(esc(label, 90).upper(), styles["kpil"]) for _, label, _ in items]
    n = len(items)
    table = Table([values, labels], colWidths=[width / n] * n)
    commands = [("VALIGN", (0, 0), (-1, 0), "BOTTOM"), ("VALIGN", (0, 1), (-1, 1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, 0), 10), ("BOTTOMPADDING", (0, 0), (-1, 0), 1),
                ("TOPPADDING", (0, 1), (-1, 1), 2), ("BOTTOMPADDING", (0, 1), (-1, 1), 8),
                ("BACKGROUND", (0, 0), (-1, -1), WHITE), ("BOX", (0, 0), (-1, -1), 0.5, RULE)]
    for i, (_, _, accent) in enumerate(items):
        commands.append(("LINEBELOW", (i, 1), (i, 1), 2.2, accent))
        if i:
            commands.append(("LINEBEFORE", (i, 0), (i, 1), 0.5, RULE))
    table.setStyle(TableStyle(commands))
    return table


def risk_matrix(counts: dict[tuple[int, int], int], width: float = 306, height: float = 322) -> Drawing:
    """5x5 matrix: columns = impact, rows = likelihood, number = incidents in the cell."""
    drawing = Drawing(width, height)
    left, bottom, cw, ch = 50, 58, 49, 42
    grid_w, grid_h = 5 * cw, 5 * ch
    drawing.add(Rect(left - 26, bottom - 34, grid_w + 34, grid_h + 80, fillColor=colors.HexColor("#f5f9fb"),
                     stroke=colors.HexColor("#e3ebf2"), strokeWidth=0.6))
    peak = max(counts.items(), key=lambda kv: (kv[1], kv[0][0] * kv[0][1]))[0] if counts else None
    for likelihood in range(1, 6):
        for impact in range(1, 6):
            level = risk.risk_level(likelihood * impact)
            n = counts.get((likelihood, impact), 0)
            x, y = left + (impact - 1) * cw, bottom + (likelihood - 1) * ch
            fill = colors.HexColor(LEVEL_COLORS[level]) if n else _tint(LEVEL_COLORS[level], 0.84)
            drawing.add(Rect(x, y, cw, ch, fillColor=fill, strokeColor=WHITE, strokeWidth=2))
            if n:
                drawing.add(String(x + cw / 2, y + ch / 2 - 5, str(n), textAnchor="middle",
                                   fontName="Helvetica-Bold", fontSize=14,
                                   fillColor=colors.HexColor(LEVEL_TEXT[level])))
            else:
                drawing.add(String(x + cw / 2, y + ch / 2 - 2.4, str(likelihood * impact), textAnchor="middle",
                                   fontName="Helvetica", fontSize=6.4, fillColor=colors.Color(0.52, 0.56, 0.6)))
            if peak == (likelihood, impact):
                drawing.add(Rect(x + 1.8, y + 1.8, cw - 3.6, ch - 3.6, fillColor=None, strokeColor=NAVY,
                                 strokeWidth=1.5))
    bands = {5: ".90+", 4: ".70+", 3: ".50+", 2: ".20+", 1: "<.20"}
    for k in range(1, 6):
        drawing.add(String(left + (k - 1) * cw + cw / 2, bottom - 11, str(k), textAnchor="middle",
                           fontName="Helvetica-Bold", fontSize=7.8, fillColor=INK))
        drawing.add(String(left - 8, bottom + (k - 1) * ch + ch / 2 + 1.8, str(k), textAnchor="end",
                           fontName="Helvetica-Bold", fontSize=8.0, fillColor=INK))
        drawing.add(String(left - 8, bottom + (k - 1) * ch + ch / 2 - 6.2, bands[k], textAnchor="end",
                           fontName="Helvetica", fontSize=5.9, fillColor=MUTED))
    drawing.add(String(left - 26, bottom + grid_h + 58, "LIKELIHOOD 1-5", fontName="Helvetica-Bold", fontSize=6.6,
                       fillColor=MUTED))
    drawing.add(String(left - 26, bottom + grid_h + 50, "banded attack probability", fontName="Helvetica",
                       fontSize=5.6, fillColor=MUTED))
    drawing.add(String(left + grid_w / 2, bottom - 23, "IMPACT 1-5  (declared per family)", textAnchor="middle",
                       fontName="Helvetica-Bold", fontSize=6.6, fillColor=MUTED))
    lx = left - 26
    for name, span in (("Low", "1-4"), ("Medium", "5-11"), ("High", "12-19"), ("Critical", "20-25")):
        drawing.add(Rect(lx, 3.4, 5.8, 5.8, fillColor=colors.HexColor(LEVEL_COLORS[name]), stroke=0))
        drawing.add(String(lx + 8.4, 4.9, f"{name} {span}", fontName="Helvetica", fontSize=5.9, fillColor=MUTED))
        lx = left - 26 + (("Low", "Medium", "High", "Critical").index(name) + 1) * grid_w / 4
    return drawing


def load_verification(path: str | Path | None) -> dict | None:
    """ATT&CK check result written by scripts/verify_grc_ids.py, or None when it has not been run."""
    target = Path(path) if path else DEFAULT_VERIFICATION
    if not target.exists():
        return None
    data = json.loads(target.read_text(encoding="utf-8"))
    return {"version": data.get("attack_version"), "date": str(data.get("checked_utc", ""))[:10],
            "failures": data.get("failures"), "ok_ids": {r["id"] for r in data.get("results", [])
                                                         if r.get("status") == "OK"}}


def _fmt_time(series: pd.Series) -> pd.Series:
    parsed = pd.to_datetime(series, errors="coerce")
    return parsed.dt.strftime("%Y-%m-%d %H:%M").fillna("-")


# ---------------------------------------------------------------------------
# page furniture: section map, cover, numbered canvas, header/footer
# ---------------------------------------------------------------------------
SECTIONS: tuple[tuple[int, str], ...] = (
    (1, "Executive summary"),
    (2, "Risk matrix"),
    (3, "Triage queue"),
    (4, "MITRE ATT&CK mapping"),
    (5, "Affected controls"),
    (6, "Explainability"),
    (7, "What flows cannot tell you, and what to do"),
    (8, "Evidence status and limitations"),
)

SECTION_NAV: dict[int, str] = {1: "Executive summary", 2: "Risk matrix", 3: "Triage queue",
                               4: "ATT&CK mapping", 5: "Affected controls", 6: "Explainability",
                               7: "Response playbook", 8: "Evidence status"}

SECTION_BLURB: dict[int, str] = {
    1: "What was analysed, what was raised, and how to read every number in this report.",
    2: "Likelihood x impact on a 5x5 grid, with each incident placed in its cell.",
    3: "Prioritised incidents, ordered by risk score and then by probability.",
    4: "The technique each family is declared to resemble, and whether the ID was checked.",
    5: "NIST CSF 2.0 and ISO/IEC 27001:2022 references, and where the risk concentrates.",
    6: "Feature groups supplied by the model side, and whether the two methods agree.",
    7: "What a flow record cannot establish, and the response steps declared per family.",
    8: "The evidence tag behind every claim, and the limits of this report.",
}


class _SectionMark(Flowable):
    """Zero-size marker recording the page a section heading landed on (for the contents page)."""

    def __init__(self, number: int, store: dict[int, int]):
        super().__init__()
        self.number = number
        self.store = store
        self.width = self.height = 0

    def wrap(self, avail_width: float, avail_height: float) -> tuple[float, float]:
        return 0, 0

    def draw(self) -> None:
        self.store.setdefault(int(self.number), int(self.canv.getPageNumber()))


class _NumberedCanvas(pdfcanvas.Canvas):
    """Canvas that can print 'PAGE x / y' once the total page count is known."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._page_states: list[dict] = []

    def showPage(self):
        self._page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._page_states)
        for state in self._page_states:
            self.__dict__.update(state)
            if self._pageNumber > 1:
                self.saveState()
                self.setFont("Helvetica-Bold", 6.6)
                self.setFillColor(MUTED)
                self.drawRightString(A4[0] - 18 * mm, 11.2 * mm, f"PAGE {self._pageNumber} / {total}")
                self.restoreState()
            pdfcanvas.Canvas.showPage(self)
        pdfcanvas.Canvas.save(self)


def _pill(canvas, x: float, y: float, text: str, fill: colors.Color, ink: colors.Color,
          size: float = 6.4) -> float:
    pad = 6.0
    width = canvas.stringWidth(text, "Helvetica-Bold", size) + 2 * pad
    canvas.setFillColor(fill)
    canvas.roundRect(x, y, width, 15, 7.5, stroke=0, fill=1)
    canvas.setFillColor(ink)
    canvas.setFont("Helvetica-Bold", size)
    canvas.drawString(x + pad, y + 4.7, text)
    return width


def draw_cover(canvas, ctx: dict) -> None:
    """Full-bleed dark cover: identity, document status, headline numbers, provenance."""
    script_w, script_h = A4
    canvas.saveState()
    canvas.setFillColor(NAVY_DEEP)
    canvas.rect(0, 0, script_w, script_h, stroke=0, fill=1)
    canvas.setFillColor(NAVY)
    canvas.rect(0, script_h * 0.29, script_w, script_h * 0.71, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#0d2740"))
    canvas.rect(script_w * 0.63, script_h * 0.29, script_w * 0.37, script_h * 0.71, stroke=0, fill=1)
    canvas.setStrokeColor(colors.HexColor("#1d3f5c"))
    canvas.setLineWidth(0.7)
    canvas.line(18 * mm, script_h - 34 * mm, script_w - 18 * mm, script_h - 34 * mm)

    canvas.setFillColor(CYAN)
    canvas.rect(18 * mm, script_h - 27.2 * mm, 3.2 * mm, 3.2 * mm, stroke=0, fill=1)
    canvas.setFillColor(WHITE)
    canvas.setFont("Helvetica-Bold", 11.5)
    canvas.drawString(18 * mm + 6.2 * mm, script_h - 27 * mm, "SENTINELX")
    canvas.setFillColor(colors.HexColor("#8fa9bd"))
    canvas.setFont("Helvetica", 6.2)
    canvas.drawRightString(script_w - 18 * mm, script_h - 26.4 * mm,
                           "S E C U R I T Y   I N T E L L I G E N C E   L A Y E R")

    canvas.setFillColor(CYAN)
    canvas.setFont("Helvetica-Bold", 7.6)
    canvas.drawString(18 * mm, script_h - 60 * mm, "I N C I D E N T   R I S K   R E P O R T")
    canvas.setFillColor(WHITE)
    canvas.setFont("Helvetica-Bold", 25)
    y = script_h - 74 * mm
    for line in simpleSplit(ctx["title"], "Helvetica-Bold", 25, script_w - 42 * mm)[:3]:
        canvas.drawString(18 * mm, y, line)
        y -= 9.4 * mm
    canvas.setFillColor(colors.HexColor("#a9c2d4"))
    canvas.setFont("Helvetica", 8.2)
    canvas.drawString(18 * mm, y + 1.2 * mm,
                      "5x5 risk scoring    |    MITRE ATT&CK    |    NIST CSF 2.0    |    ISO/IEC 27001:2022")
    canvas.setFillColor(CYAN)
    canvas.rect(18 * mm, y - 5.6 * mm, 44 * mm, 1.4, stroke=0, fill=1)

    px, py = 18 * mm, y - 15 * mm
    for text, fill, ink in ctx["pills"]:
        px += _pill(canvas, px, py, text, fill, ink) + 5
    canvas.setFillColor(colors.HexColor("#8fa9bd"))
    canvas.setFont("Helvetica", 7.0)
    canvas.drawString(18 * mm, py - 9 * mm, ctx["status_note"])

    base = script_h * 0.335
    col = (script_w - 36 * mm) / 4
    for i, (value, label) in enumerate(ctx["kpis"]):
        x = 18 * mm + i * col
        canvas.setFillColor(CYAN if i == 3 else WHITE)
        canvas.setFont("Helvetica-Bold", 19)
        canvas.drawString(x, base, value)
        canvas.setFillColor(colors.HexColor("#8fa9bd"))
        canvas.setFont("Helvetica-Bold", 6.0)
        canvas.drawString(x, base - 5.2 * mm, label)
        if i:
            canvas.setStrokeColor(colors.HexColor("#22445f"))
            canvas.setLineWidth(0.7)
            canvas.line(x - 5 * mm, base - 1.2 * mm, x - 5 * mm, base + 5.4 * mm)

    canvas.setStrokeColor(colors.HexColor("#1d3f5c"))
    canvas.setLineWidth(0.7)
    canvas.line(18 * mm, script_h * 0.245, script_w - 18 * mm, script_h * 0.245)
    xw = (script_w - 36 * mm) / 2
    for i, (label, value) in enumerate(ctx["meta_rows"]):
        x = 18 * mm + (i % 2) * xw
        ty = script_h * 0.215 - (i // 2) * 11 * mm
        canvas.setFillColor(colors.HexColor("#6f8ca3"))
        canvas.setFont("Helvetica-Bold", 6.0)
        canvas.drawString(x, ty, label.upper())
        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica", 8.0)
        canvas.drawString(x, ty - 4.6 * mm, value[:76])

    canvas.setFillColor(NAVY_DEEP)
    canvas.rect(0, 0, script_w, 16 * mm, stroke=0, fill=1)
    canvas.setFillColor(CYAN)
    canvas.rect(0, 16 * mm, script_w, 0.9, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#8fa9bd"))
    canvas.setFont("Helvetica", 6.6)
    canvas.drawString(18 * mm, 6.2 * mm, "SENTINELX  |  security layer  |  defensive evaluation only")
    canvas.drawRightString(script_w - 18 * mm, 6.2 * mm, ctx["foot_right"])
    canvas.restoreState()

def _section_header(number: int, title: str, blurb: str, st: dict,
                    pages: dict[int, int] | None = None) -> list:
    """Section opener: big numeral, title, accent rule, one-line purpose."""
    numeral = Paragraph(f'{number:02d}', ParagraphStyle("num", parent=st["h1"], fontSize=22, leading=24,
                                                        textColor=CYAN))
    block = [Paragraph("SECTION", st["tiny"]), Spacer(1, 1.5), Paragraph(esc(title), st["h1"])]
    head = Table([[numeral, block]], colWidths=[15 * mm, PAGE_W - 15 * mm])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                              ("LINEBEFORE", (1, 0), (1, 0), 0.8, RULE)]))
    story = [_SectionMark(number, pages)] if pages is not None else []
    return story + [head, Spacer(1, 3), _rule(), Spacer(1, 7), Paragraph(esc(blurb), st["lede"]), Spacer(1, 11)]


def _section_for_page(page: int, pages: dict[int, int]) -> str:
    if page == 2:
        return "Contents"
    started = [(start, number) for number, start in pages.items() if start <= page]
    if not started:
        return ""
    start, number = max(started)
    name = SECTION_NAV.get(number, "")
    return name if page == start else f"{name}  (continued)"


_NUMBER_WORDS = {5: 'Five', 6: 'Six', 7: 'Seven', 8: 'Eight'}


def _make_decorators(pages: dict[int, int], ctx: dict, review_pending: bool):
    def decorate(canvas, doc):
        page = canvas.getPageNumber()
        if page == 1:
            draw_cover(canvas, ctx)
            return
        width, height = A4
        canvas.saveState()
        canvas.setFillColor(NAVY_DEEP)
        canvas.rect(0, height - TOP_BAND, width, TOP_BAND, stroke=0, fill=1)
        canvas.setFillColor(CYAN)
        canvas.rect(18 * mm, height - TOP_BAND + 4.4 * mm, 2.3 * mm, 2.3 * mm, stroke=0, fill=1)
        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica-Bold", 7.2)
        canvas.drawString(18 * mm + 4.4 * mm, height - TOP_BAND + 4.1 * mm, "SENTINELX")
        canvas.setFillColor(colors.HexColor("#7f9bb1"))
        canvas.setFont("Helvetica", 6.4)
        canvas.drawString(18 * mm + 22 * mm, height - TOP_BAND + 4.1 * mm, "/  INCIDENT RISK REPORT")
        canvas.setFillColor(colors.HexColor("#cfe0ea"))
        canvas.setFont("Helvetica-Bold", 6.8)
        canvas.drawRightString(width - 18 * mm, height - TOP_BAND + 4.1 * mm, _section_for_page(page, pages))
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, 13.6 * mm, width - 18 * mm, 13.6 * mm)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 6.4)
        canvas.drawString(18 * mm, 11.2 * mm, "Defensive evaluation only. Draft mapping." if review_pending
                          else "Defensive evaluation only.")
        canvas.restoreState()

    return decorate


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
def build_report(
    incidents: pd.DataFrame,
    out_path: str | Path | BinaryIO,
    *,
    family_col: str = "family",
    prob_col: str = "noisy_or",
    host_col: str = "src_ip",
    time_col: str = "window_start",
    min_probability: float = 0.5,
    top_n: int = 15,
    mask_ips: bool = True,
    title: str = "SentinelX incident risk report",
    source_note: str = "",
    synthetic: bool = False,
    explanations: dict | None = None,
    calibration_ece: float | None = None,
    verification_path: str | Path | None = None,
    mapping: dict | None = None,
    generated_at: dt.datetime | None = None,
) -> Path:
    """Write the PDF to a path or to a binary stream (for example `io.BytesIO`, for a download button).

    `incidents` is the team's incident table (one row per window). Returns `out_path` unchanged.
    """
    for column in (family_col, prob_col):
        if column not in incidents.columns:
            raise ValueError(f"incident table has no column '{column}'")
    if not 0.0 <= min_probability <= 1.0:
        raise ValueError("min_probability must be within [0, 1]")
    mapping = mapping if mapping is not None else risk.load_mapping()
    meta = risk.load_meta()
    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    verification = load_verification(verification_path)
    generated = (generated_at or dt.datetime.now(dt.UTC)).strftime("%Y-%m-%d %H:%M UTC")
    st = _styles()
    rev = risk.review_status(meta)
    ev = meta.get("evidence", {})
    ai_checked = all(str(ev.get(k, "")).startswith("SRC") for k in ("nist_csf", "iso27001"))
    codes_checked = rev["state"] != "pending" and {"nist_csf", "iso27001", "control_names"} <= set(rev["scope"])
    review_pending = rev["state"] != "complete"   # draft banners stay until EVERY review item is recorded
    if rev["state"] == "complete":
        review_line = f"reviewed by {rev['reviewer']} on {rev['date']} against {rev['source']}"
    elif rev["state"] == "partial":
        review_line = (f"partly reviewed by {rev['reviewer']} on {rev['date']} (checked: {', '.join(rev['scope'])}; "
                       f"still open: {', '.join(rev['missing'])})")
    else:
        review_line = "not reviewed by a human yet"

    scored = risk.score_incidents(incidents, family_col, prob_col, mapping)
    n_windows = len(incidents)
    alerts = scored[scored[prob_col].astype(float) >= min_probability].copy()
    alerts["_family"] = alerts[family_col].astype(str).str.strip()
    alerts["_p"] = alerts[prob_col].astype(float)
    alerts["_host"] = (alerts[host_col].map(mask_ip if mask_ips else lambda v: safe_text(v, 40, escape=False))
                       if host_col in alerts.columns else "-")
    alerts["_time"] = _fmt_time(alerts[time_col]) if time_col in alerts.columns else "-"
    alerts = alerts.sort_values(["risk_score", "_p"], ascending=[False, False], kind="stable")
    counts: dict[tuple[int, int], int] = {}
    for key, n in alerts.groupby(["likelihood", "impact"]).size().items():
        counts[(int(key[0]), int(key[1]))] = int(n)
    by_family = (alerts.groupby("_family", sort=False).agg(n=("risk_score", "size"), top=("risk_score", "max"),
                                                           key=("mapping_key", "first"), mapped=("mapped", "first"))
                 .sort_values(["top", "n"], ascending=False))
    level_counts = {name: int((alerts["risk_level"] == name).sum()) for name in LEVEL_COLORS}
    # count the real hosts: masking turns many addresses of one /24 into one label, so it must not be counted
    n_hosts = int(alerts[host_col].astype(str).str.strip().nunique()) if len(alerts) and host_col in alerts.columns else 0
    top_score = int(alerts["risk_score"].max()) if len(alerts) else 0
    top_level = risk.risk_level(top_score) if len(alerts) else "Low"

    def level_text(level: str) -> str:
        return f'<font color="{LEVEL_TEXT[level]}"><b>{esc(level)}</b></font>'

    # ---- cover context ----
    pills: list[tuple[str, colors.Color, colors.Color]] = []
    if synthetic:
        pills.append(("SYNTHETIC DEMO DATA", colors.HexColor("#12374f"), CYAN))
    if rev["state"] == "partial":
        pills.append(("MAPPING PARTLY REVIEWED", colors.HexColor("#5a4110"), colors.HexColor("#f4cf87")))
    elif review_pending:
        pills.append(("DRAFT MAPPING", colors.HexColor("#5a4110"), colors.HexColor("#f4cf87")))
    else:
        pills.append(("MAPPING REVIEWED", colors.HexColor("#15493c"), colors.HexColor("#8fd6bf")))
    if synthetic:
        cover_status = "Plumbing check only: no number in this document is a result."
    elif review_pending:
        cover_status = f"The framework mapping is {review_line} (see section 8)."
    else:
        cover_status = f"The framework mapping was {review_line}."
    ctx = {
        "title": title,
        "pills": pills,
        "status_note": cover_status,
        "kpis": [(f"{n_windows:,}", "HOST/TIME WINDOWS"), (f"{len(alerts):,}", "INCIDENTS RAISED"),
                 (f"{n_hosts}", "DISTINCT HOSTS"), (f"{top_score}", f"TOP SCORE | {top_level.upper()}")],
        "meta_rows": [("Generated", generated),
                      ("Source", source_note or "incident table supplied by the caller"),
                      ("Incident threshold", f"attack probability >= {min_probability:.2f}; queue shows top {top_n}"),
                      ("Evidence basis", (f"{len(verification['ok_ids'])} ATT&CK IDs checked" if verification
                                          else "ATT&CK ID check not run"))],
        "foot_right": "Generated " + generated,
    }

    def compose(pages: dict[int, int]) -> list:
        # page 1 is painted entirely by the first-page hook; the story only has to move past it
        story: list = [Spacer(1, 1), PageBreak()]

        # ===================== contents =====================
        rows = [[Paragraph("#", st["headc"]), Paragraph("SECTION", st["head"]),
                 Paragraph("WHAT IT COVERS", st["head"]), Paragraph("PAGE", st["headc"])]]
        shown = [(num, nm) for num, nm in SECTIONS if not (num == 6 and not explanations)]
        n_sections = len(shown)
        for number, name in shown:
            page_no = pages.get(number)
            rows.append([Paragraph(str(number), st["cellbc"]),
                         Paragraph(esc(f"{number}. {name}"), st["cellb"]),
                         Paragraph(esc(SECTION_BLURB[number]), st["small"]),
                         Paragraph(str(page_no) if page_no else "", st["cellc"])])
        story += [Paragraph("Contents", ParagraphStyle("ct", parent=st["h1"], fontSize=20, leading=23)),
                  Spacer(1, 3), _rule(), Spacer(1, 6),
                  Paragraph(f"{_NUMBER_WORDS.get(n_sections, str(n_sections))} short sections; each starts on its own "
                            "page. The running header always names the section you are in."
                            + ("" if explanations else " Number 6 is reserved for the optional per-incident "
                               "explanations section, shown only when explanations are supplied."), st["lede"]), Spacer(1, 11),
                  _grid(rows, [10, 54, 96, 14]), Spacer(1, 12)]

        notes = []
        if synthetic:
            notes.append(("SYNTHETIC DEMO DATA", "plumbing check only. No number in this report is a result.",
                          CYAN_INK, colors.HexColor("#eef8fa")))
        if review_pending:
            notes.append(("DRAFT", f"the framework mapping is {review_line} (see section 8).",
                          AMBER, AMBER_BG))
        for tag, text, accent, bg in notes:
            box = Table([[Paragraph(f'<font color="{hexval(accent)}"><b>{esc(tag)}</b></font>', st["cell"]),
                          Paragraph(esc(text), st["cell"])]], colWidths=[24 * mm, PAGE_W - 24 * mm])
            box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), bg),
                                     ("LINEBEFORE", (0, 0), (0, 0), 2.4, accent),
                                     ("BOX", (0, 0), (-1, -1), 0.5, _mix(accent, WHITE, 0.62)),
                                     ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                     ("LEFTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 5),
                                     ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
            story += [box, Spacer(1, 4)]
        story.append(PageBreak())

        # ===================== 1 executive summary =====================
        story += _section_header(1, "1. Executive summary", SECTION_BLURB[1], st, pages)
        story.append(Paragraph(
            f"<b>{n_windows:,}</b> host/time windows were analysed. <b>{len(alerts):,}</b> were raised as incidents "
            f"(attack probability &gt;= {min_probability:.2f}), involving <b>{n_hosts}</b> distinct hosts.",
            st["lede"]))
        story.append(Spacer(1, 10))
        story.append(_kpi_strip([(f"{n_windows:,}", "windows analysed", CYAN_INK),
                                 (f"{len(alerts):,}", "incidents raised", NAVY_SOFT),
                                 (f"{n_hosts}", "hosts involved", CYAN_INK),
                                 (f"{top_score}", f"highest score | {top_level.lower()}",
                                  colors.HexColor(LEVEL_COLORS[top_level]))], st))
        story.append(Spacer(1, 11))

        if len(alerts):
            first = alerts.iloc[0]
            level = first["risk_level"]
            accent = colors.HexColor(LEVEL_COLORS[level])
            text_cell = [Paragraph("HIGHEST RISK INCIDENT", st["label"]), Spacer(1, 3),
                         Paragraph(f'<font color="{LEVEL_COLORS[level]}"><b>{esc(first["_family"])}</b></font>',
                                   ParagraphStyle("fam", parent=st["cell"], fontName="Helvetica-Bold", fontSize=14,
                                                  leading=17, textColor=NAVY)),
                         Spacer(1, 5),
                         Paragraph(f"From host <b>{esc(first['_host'])}</b> at {esc(first['_time'])}: "
                                   f"likelihood {int(first['likelihood'])} x impact {int(first['impact'])} = "
                                   f"<b>{int(first['risk_score'])} ({esc(first['risk_level'])})</b>.", st["lede"])]
            stat = Table([[Paragraph(f'<font color="{LEVEL_TEXT[level]}"><b>{int(first["risk_score"])}</b>'
                                     f'<br/>{esc(level).upper()}</font>',
                                     ParagraphStyle("big", parent=st["cell"], alignment=TA_CENTER,
                                                    fontName="Helvetica-Bold", fontSize=12, leading=13))]],
                         colWidths=[35 * mm], rowHeights=[27 * mm])
            stat.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), accent),
                                      ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                      ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
            card = Table([[text_cell, stat]], colWidths=[PAGE_W - 35 * mm, 35 * mm])
            card.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), WHITE),
                                      ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                                      ("LINEBEFORE", (0, 0), (0, 0), 2.8, accent),
                                      ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                      ("LEFTPADDING", (0, 0), (0, 0), 10), ("RIGHTPADDING", (0, 0), (0, 0), 10),
                                      ("LEFTPADDING", (1, 0), (1, 0), 0), ("RIGHTPADDING", (1, 0), (1, 0), 0),
                                      ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                                      ("TOPPADDING", (0, 0), (0, 0), 9), ("BOTTOMPADDING", (0, 0), (0, 0), 9)]))
            story += [card, Spacer(1, 12)]
        else:
            story += [Paragraph("No window reached the incident threshold; there is nothing to triage.", st["body"]),
                      Spacer(1, 8)]

        if len(alerts):
            story.append(Paragraph("Incidents by risk level", st["h2"]))
            story += [_level_strip(level_counts), Spacer(1, 12)]

        if len(by_family):
            story.append(Paragraph("Families at a glance", st["h2"]))
            rows = [_head(["Attack family", "Incidents", "Highest score", "Level", "Mapping"], st,
                          centered=[1, 2, 3])]
            extra = []
            for i, (family, r) in enumerate(by_family.head(6).iterrows(), start=1):
                level = risk.risk_level(int(r["top"]))
                rows.append([Paragraph(esc(family), st["cellb"]), Paragraph(str(int(r["n"])), st["cellc"]),
                             Paragraph(str(int(r["top"])), st["cellbc"]),
                             Paragraph(level_text(level), st["cellc"]),
                             Paragraph("mapped" if r["mapped"] else "unmapped (fallback entry)", st["small"])])
                extra.append(("BACKGROUND", (3, i), (3, i), colors.HexColor(LEVEL_COLORS[level])))
            story += [_grid(rows, [52, 24, 27, 22, 49], extra=extra), Spacer(1, 4)]
            story.append(Paragraph("Counts and highest scores come from the same scoring pass as the triage queue.",
                                   st["small"]))

        caveat_ece = (f"The probabilities have a measured calibration error (ECE) of {calibration_ece:.3f}."
                      if calibration_ece is not None else
                      "No calibration error was supplied, so treat likelihood as uncalibrated.")
        story.append(Spacer(1, 11))
        story.append(_card([Paragraph(f'<font color="{hexval(AMBER_INK)}"><b>READ THIS FIRST</b></font>',
                                     st["label"]), Spacer(1, 3),
                            Paragraph(
                                "<b>Likelihood</b> means <i>how sure the system is that something malicious "
                                "happened</i>, not that the named family is right. " + esc(caveat_ece) +
                                " <b>Impact</b> is declared per family and ignores asset value. Flow records carry "
                                "no payload, so a mapping says what the behaviour resembles, not that a technique "
                                "was used.", st["cells"])],
                           accent=AMBER, bg=AMBER_BG, border=_mix(AMBER, WHITE, 0.68)))
        story.append(PageBreak())

        # ===================== 2 risk matrix =====================
        story += _section_header(2, "2. Risk matrix", SECTION_BLURB[2], st, pages)
        side = [Paragraph("HOW TO READ THE GRID", st["label"]), Spacer(1, 2.5),
                Paragraph("Each number is the count of incidents in that likelihood x impact cell; empty cells "
                          "show the score they would carry. Colours are the risk level. An incident is plotted "
                          "once, using the family the model predicted.", st["cells"]), Spacer(1, 8),
                Paragraph("RISK LEVELS (SCORE)", st["label"]), Spacer(1, 3)]
        legend = Table([[[Paragraph(f'<font color="{LEVEL_COLORS[n]}"><b>{n}</b></font>', st["cells"]),
                          Paragraph(span, st["small"])] for n, span in
                         (("Low", "1-4"), ("Medium", "5-11"), ("High", "12-19"), ("Critical", "20-25"))]],
                       colWidths=[(PAGE_W - 306 - 18) / 4] * 4)
        legend.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                    ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                                    ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        side += [legend, Spacer(1, 8), Paragraph("LIKELIHOOD BANDS", st["label"]), Spacer(1, 2.5),
                 Paragraph("&gt;= 0.90 = 5<br/>&gt;= 0.70 = 4<br/>&gt;= 0.50 = 3<br/>&gt;= 0.20 = 2<br/>"
                           "below 0.20 = 1", st["cells"]), Spacer(1, 8),
                 Paragraph("INCIDENTS PLACED", st["label"]), Spacer(1, 2.5)]
        placed = Table([[[Paragraph(f'<font color="{LEVEL_COLORS[n]}"><b>{level_counts[n]}</b></font>', st["cells"]),
                          Paragraph(n, st["tiny"])] for n in LEVEL_ORDER]],
                       colWidths=[(PAGE_W - 306 - 18) / 4] * 4)
        placed.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                    ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                                    ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        side += [placed]
        layout = Table([[risk_matrix(counts), _card(side, bg=colors.HexColor("#f8fbfd"), width=PAGE_W - 306 - 8)]],
                       colWidths=[306, PAGE_W - 306])
        layout.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                    ("RIGHTPADDING", (0, 0), (0, 0), 6), ("RIGHTPADDING", (1, 0), (1, 0), 0),
                                    ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        story += [layout, Spacer(1, 12),
                  Paragraph("The peak cell is outlined in dark navy, so the worst concentration is visible at a "
                            "glance. The number printed in an empty cell is the score an incident would carry "
                            "there.", st["small"])]
        story.append(PageBreak())

        # ===================== 3 triage queue =====================
        story += _section_header(3, "3. Triage queue", SECTION_BLURB[3], st, pages)
        if len(alerts):
            shown = alerts.head(top_n)
            rows = [_head(["#", "Host", "Window start (UTC)", "Family", "P(attack)", "L", "I", "Score", "Level",
                           "Tactic"], st, centered=[0, 4, 5, 6, 7, 8])]
            extra = []
            for i, (_, r) in enumerate(shown.iterrows(), start=1):
                level = r["risk_level"]
                rows.append([Paragraph(str(i), st["cellc"]), Paragraph(esc(r["_host"]), st["cell"]),
                             Paragraph(esc(r["_time"]), st["cell"]),
                             Paragraph(esc(r["_family"]) + ("" if r["mapped"] else " (unmapped)"), st["cellb"]),
                             Paragraph(f"{r['_p']:.2f}", st["cellc"]),
                             Paragraph(str(int(r["likelihood"])), st["cellc"]),
                             Paragraph(str(int(r["impact"])), st["cellc"]),
                             Paragraph(str(int(r["risk_score"])), st["cellbc"]),
                             Paragraph(level_text(level), st["cellc"]),
                             Paragraph(esc(mapping[r["mapping_key"]]["tactic"]), st["cells"])])
                extra.append(("BACKGROUND", (8, i), (8, i), colors.HexColor(LEVEL_COLORS[level])))
            story += [_grid(rows, [7, 27, 28, 25, 14, 6, 6, 11, 15, 35], extra=extra), Spacer(1, 5)]
            story.append(Paragraph("L = likelihood band of the attack probability, I = impact declared for the "
                                   "family, Score = L x I. Level colours are identical everywhere in this report.",
                                   st["small"]))
            if len(alerts) > top_n:
                story += [Spacer(1, 3),
                          Paragraph(f"Showing the top {top_n} of {len(alerts):,} incidents, ordered by risk score, "
                                    "then probability.", st["small"])]
            repeat = (alerts.groupby("_host").agg(n=("risk_score", "size"), top=("risk_score", "max"),
                                                  fams=("_family", lambda s: ", ".join(sorted(set(s))[:3])))
                      .query("n >= 2").sort_values(["top", "n"], ascending=False).head(5))
            if len(repeat):
                story += [Spacer(1, 13), Paragraph("Repeat offenders (hosts with two or more incidents)", st["h2"])]
                rows = [_head(["Host", "Incidents", "Highest score", "Families"], st, centered=[1, 2])]
                extra = []
                for i, (host, r) in enumerate(repeat.iterrows(), start=1):
                    level = risk.risk_level(int(r["top"]))
                    rows.append([Paragraph(esc(host), st["cellb"]), Paragraph(str(int(r["n"])), st["cellc"]),
                                 Paragraph(f'<font color="{LEVEL_TEXT[level]}"><b>{int(r["top"])}</b></font>',
                                           st["cellc"]),
                                 Paragraph(esc(r["fams"]), st["cells"])])
                    extra.append(("BACKGROUND", (2, i), (2, i), colors.HexColor(LEVEL_COLORS[level])))
                story += [_grid(rows, [40, 22, 28, 84], extra=extra), Spacer(1, 5)]
                story.append(Paragraph("A host that keeps reappearing is usually one campaign, not many separate "
                                       "incidents.", st["small"]))
        else:
            story.append(Paragraph("Nothing to triage.", st["body"]))
        story.append(PageBreak())

        # ===================== 4 ATT&CK =====================
        story += _section_header(4, "4. MITRE ATT&CK mapping", SECTION_BLURB[4], st, pages)
        if len(by_family):
            rows = [_head(["Attack family", "Technique", "Tactic", "ID check"], st)]
            extra = []
            verified = 0
            for i, (family, r) in enumerate(by_family.iterrows(), start=1):
                entry = mapping[r["key"]]
                techniques = "<br/>".join(f"{esc(t['id'])} {esc(t['name'])}" for t in entry["mitre"]) or \
                    "No technique claimed (analyst must classify)"
                if not entry["mitre"]:
                    check, ink, stripe = "-", hexval(MUTED), hexval(RULE)
                elif verification and all(t["id"] in verification["ok_ids"] for t in entry["mitre"]):
                    check = f"RAN, ATT&amp;CK v{esc(verification['version'])}"
                    ink, stripe = hexval(TEAL_INK), hexval(TEAL_INK)
                    verified += 1
                else:
                    check, ink, stripe = "not verified", hexval(AMBER_INK), hexval(AMBER)
                rows.append([Paragraph(esc(family) + ("" if r["mapped"] else "<br/>(unmapped: fallback entry)"),
                                       st["cellb"]),
                             Paragraph(techniques, st["cells"]),
                             Paragraph(esc(entry["tactic"]), st["cells"]),
                             Paragraph(f'<font color="{ink}"><b>{check}</b></font>' if check != "-" else check,
                                       st["cells"])])
                extra.append(("LINEBEFORE", (3, i), (3, i), 2.0, colors.HexColor(stripe)))
            story += [_grid(rows, [30, 66, 44, 34], extra=extra), Spacer(1, 9)]
            summary = _card([
                Paragraph(f'<font color="{hexval(CYAN_INK)}"><b>{verified} of {len(by_family)}</b></font> '
                          f'<font color="{hexval(BODY_INK)}">families have every technique ID checked against the '
                          f'official ATT&amp;CK data.</font>', st["cells"]), Spacer(1, 3),
                Paragraph("The technique is chosen from the dataset description of each family, not from what the "
                          "flows show. An ID check confirms the identifier and its name exist; it says nothing "
                          "about whether the behaviour was observed.", st["small"])],
                accent=CYAN, bg=colors.HexColor("#f4f9fb"), border=RULE, pad=(9, 9, 7, 7))
            story.append(summary)
        else:
            story.append(Paragraph("No incidents, so no techniques apply.", st["body"]))
        story.append(PageBreak())

        # ===================== 5 controls =====================
        story += _section_header(5, "5. Affected controls", SECTION_BLURB[5], st, pages)
        if len(by_family):
            names_nist, names_iso = catalog["nist_csf"], catalog["iso27001"]
            rows = [_head(["Attack family", "NIST CSF 2.0", "ISO/IEC 27001:2022 Annex A"], st)]
            for family, r in by_family.iterrows():
                entry = mapping[r["key"]]
                nist = "<br/>".join(f'<b>{esc(c)}</b>&nbsp; {esc(names_nist.get(c, ""))}' for c in entry["nist_csf"])
                iso = "<br/>".join(f'<b>{esc(c)}</b>&nbsp; {esc(names_iso.get(c, ""))}' for c in entry["iso27001"])
                rows.append([Paragraph(esc(family), st["cellb"]), Paragraph(nist, st["cells"]),
                             Paragraph(iso, st["cells"])])
            story += [_grid(rows, [30, 62, 82]), Spacer(1, 13)]

            hot: dict[tuple[str, str], list] = {}
            per_key = alerts.groupby("mapping_key")["risk_score"].agg(n="size", total="sum")
            for key, agg in per_key.iterrows():
                entry = mapping[key]
                for framework, codes in (("NIST CSF", entry["nist_csf"]), ("ISO 27001", entry["iso27001"])):
                    for code in codes:
                        acc = hot.setdefault((framework, code), [0, 0])
                        acc[0] += int(agg["n"])
                        acc[1] += int(agg["total"])
            ranked = sorted(hot.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))[:6]
            story.append(Paragraph("Control hot-spots: controls cited by the most risk", st["h2"]))
            ceiling = max((total for _, (_, total) in ranked), default=1) or 1
            rows = [_head(["Control", "Framework", "Incidents citing it", "Sum of risk scores", "Relative weight"],
                          st, centered=[1, 2, 3])]
            for (framework, code), (n, total) in ranked:
                name = (names_nist if framework == "NIST CSF" else names_iso).get(code, "")
                rows.append([Paragraph(f'<b>{esc(code)}</b> {esc(name)}', st["cells"]),
                             Paragraph(esc(framework), st["small"]), Paragraph(str(n), st["cellc"]),
                             Paragraph(str(total), st["cellbc"]),
                             _bar(total, ceiling, 44, 6, CYAN_INK)])
            story += [_grid(rows, [70, 20, 24, 24, 36]), Spacer(1, 6)]
            cat_meta = catalog["_meta"]
            if str(cat_meta.get("human_review", "PENDING")).upper().startswith("PENDING"):
                names_status = ("Control names are RECALL (written from memory, human review pending)."
                                if str(cat_meta.get("evidence", "")).startswith("RECALL")
                                else "Control names were compared with the published lists by an AI assistant; "
                                     "no human review yet.")
            else:
                names_status = esc("Control names were reviewed by a human: " + str(cat_meta["human_review"]) + ".")
            story.append(_card([Paragraph("Evidence tag for these names", st["label"]), Spacer(1, 2.5),
                                Paragraph(names_status + " A reference shows which "
                                          "control area the behaviour touches. It is not evidence that the control "
                                          "was in place, tested or effective.", st["cells"])],
                               accent=AMBER, bg=AMBER_BG, border=_mix(AMBER, WHITE, 0.68)))
        else:
            story.append(Paragraph("No incidents, so no controls are affected.", st["body"]))
        story.append(PageBreak())

        # ===================== 6 explainability (optional) =====================
        if explanations:
            story += _section_header(6, "6. Explainability", SECTION_BLURB[6], st, pages)
            rows = [_head(["Attack family", "Top feature groups (weight)", "Agreement of the two methods"], st)]
            extra = []
            for i, (family, info) in enumerate(list(explanations.items())[:12], start=1):
                feats = ", ".join(f"{esc(n, 60)} ({float(w):.2f})" for n, w in list(info.get("features", []))[:5])
                status = str(info.get("status") or "not checked")
                rows.append([Paragraph(esc(family), st["cellb"]), Paragraph(feats or "-", st["cells"]),
                             Paragraph(esc(status), st["whitebold"] if status == "disputed" else st["cells"])])
                if status == "disputed":
                    extra += [("BACKGROUND", (2, i), (2, i), AMBER),
                              ("TEXTCOLOR", (2, i), (2, i), colors.HexColor("#241a06"))]
            story += [_grid(rows, [30, 104, 40], extra=extra), Spacer(1, 9)]
            story.append(_card([Paragraph(f'<font color="{hexval(AMBER_INK)}"><b>NOT A FINDING</b></font>',
                                          st["label"]), Spacer(1, 2.5),
                                Paragraph("A disputed explanation must not be read as a finding.", st["cells"])],
                               accent=AMBER, bg=AMBER_BG, border=_mix(AMBER, WHITE, 0.68)))
            story.append(PageBreak())

        # ===================== 7 playbook =====================
        story += _section_header(7, "7. What flows cannot tell you, and what to do", SECTION_BLURB[7], st, pages)
        if len(by_family):
            story += [Paragraph(
                "One card per attack family, in the same order as the triage queue. The first line is the limit of what "
                "a network flow record can establish; the second explains why the mapping was declared; the numbered "
                "steps are the recommended actions, not a confirmed incident timeline.", st["lede"]), Spacer(1, 10)]
            for family, r in by_family.head(8).iterrows():
                entry = mapping[r["key"]]
                level = risk.risk_level(int(r["top"]))
                accent = colors.HexColor(LEVEL_COLORS[level])
                head = Table([[Paragraph(esc(family), st["cardtitle"]),
                               Paragraph(f'<b>{esc(level).upper()}</b>  |  highest score {int(r["top"])}  |  '
                                         f'{int(r["n"])} incident(s)', st["cardmeta"])]],
                             colWidths=[PAGE_W - 66 * mm, 66 * mm])
                head.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), accent),
                                          ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                          ("LEFTPADDING", (0, 0), (0, 0), 9), ("RIGHTPADDING", (1, 0), (1, 0), 9),
                                          ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
                body: list = [Paragraph("EVIDENCE LIMIT", st["h3"]),
                              Paragraph(esc(entry["flow_evidence_limit"]), st["cells"]), Spacer(1, 5),
                              Paragraph("WHY THIS MAPPING", st["h3"]),
                              Paragraph(esc(entry["rationale"]), st["cells"]), Spacer(1, 6),
                              Paragraph("RECOMMENDED RESPONSE", st["h3"]), Spacer(1, 1)]
                for step, action in enumerate(entry["recommended_actions"], start=1):
                    body.append(Paragraph(f'<font color="{hexval(CYAN_INK)}"><b>{step}</b></font>&nbsp;&nbsp;'
                                          f'{esc(action)}', st["step"]))
                story.append(KeepTogether([head, _card(body, bg=WHITE, border=RULE, pad=(9, 9, 5, 8)),
                                           Spacer(1, 8)]))
        else:
            story.append(Paragraph("No incidents, so no playbook applies.", st["body"]))
        story.append(PageBreak())

        # ===================== 8 evidence and limitations =====================
        story += _section_header(8, "8. Evidence status and limitations", SECTION_BLURB[8], st, pages)
        tags = Table([[[Paragraph(f'<font color="{hexval(ink)}"><b>{tag}</b></font>', st["cells"]),
                        Paragraph(text, st["tiny"])] for tag, text, ink in (
                           ("RAN", "executed here, output kept", TEAL_INK),
                           ("SRC", "named external source", CYAN_INK),
                           ("RECALL", "from memory, not checked", AMBER_INK),
                           ("DECLARED", "a team decision, not a measurement", RED_INK))]],
                     colWidths=[PAGE_W / 4] * 4)
        tags.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafc")),
                                  ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                                  ("INNERGRID", (0, 0), (-1, -1), 0.5, RULE),
                                  ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                                  ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        story += [Paragraph("How to read the evidence tags", st["h2"]), tags, Spacer(1, 12)]

        attack_status = (f"RAN: {len(verification['ok_ids'])} IDs checked against official ATT&amp;CK data v"
                         f"{esc(verification['version'])} on {esc(verification['date'])}, "
                         f"failures {esc(verification['failures'])}"
                         if verification else "NOT VERIFIED: the check has not been run")
        ece_status = f"measured ECE {calibration_ece:.3f}" if calibration_ece is not None else "not supplied"
        rows = [_head(["What is claimed", "Evidence tag", "Status"], st)]
        extra = []
        items = [
            ("ATT&amp;CK technique IDs and names", "RAN" if verification else "NOT VERIFIED", attack_status,
             hexval(TEAL_BG if verification else RED_BG), hexval(TEAL_INK if verification else RED_INK)),
            ("Which technique fits which family", "DECLARED", "DECLARED from dataset descriptions",
             hexval(WHITE), hexval(NAVY)),
            ("NIST CSF 2.0 and ISO 27001 codes and names",
             "SRC" if (codes_checked or ai_checked) else "RECALL",
             esc(f"SRC (checked by {rev['reviewer']} against {rev['source']})") if codes_checked
             else ("SRC (compared with the published lists by an AI assistant; no human review yet)" if ai_checked
                   else "RECALL (from memory, not yet checked against the documents)"),
             hexval(TEAL_BG if codes_checked else AMBER_BG), hexval(TEAL_INK if codes_checked else AMBER_INK)),
            ("Impact values and likelihood bands", "DECLARED", "DECLARED by the team",
             hexval(WHITE), hexval(NAVY)),
            ("Probability calibration", "MEASURED" if calibration_ece is not None else "MISSING",
             esc(ece_status), hexval(TEAL_BG if calibration_ece is not None else AMBER_BG),
             hexval(TEAL_INK if calibration_ece is not None else AMBER_INK)),
            ("Human review of the mapping", "REVIEW",
             esc(review_line[0].upper() + review_line[1:]),
             hexval(AMBER_BG if review_pending else TEAL_BG),
             hexval(AMBER_INK if review_pending else TEAL_INK)),
        ]
        for item, tag, status, bg, ink in items:
            rows.append([Paragraph(item, st["cellb"]),
                         Paragraph(f'<font color="{ink}"><b>{esc(tag)}</b></font>', st["cells"]),
                         Paragraph(status, st["cells"])])
            extra.append(("BACKGROUND", (1, len(rows) - 1), (1, len(rows) - 1), colors.HexColor(bg)))
        story += [_grid(rows, [58, 24, 92], extra=extra), Spacer(1, 13)]

        story.append(Paragraph("What this report cannot tell you", st["h2"]))
        limits = (
            "The family is the model's prediction; a wrong family changes the impact and the playbook.",
            "Likelihood is a proxy for model confidence, not an exploitation probability.",
            "Impact is fixed per family and not tied to asset value, exposure or existing controls.",
            "The testbed has few attacker hosts, so detection quality on this kind of data is optimistic.",
            "Families with very few rows (Infiltration, Heartbleed) are indicative only.",
            "This report supports defensive evaluation of network flow data. It is not a compliance attestation.",
        )
        rows = [[Paragraph(f'<font color="{hexval(RED_INK)}"><b>{i:02d}</b></font>', st["cells"]),
                 Paragraph(esc(text), st["cells"])] for i, text in enumerate(limits, start=1)]
        panel = _grid(rows, [11, 163], header=False, zebra=False,
                      extra=[("BACKGROUND", (0, 0), (-1, -1), RED_BG),
                             ("BOX", (0, 0), (-1, -1), 0.5, _mix(RED_INK, WHITE, 0.74)),
                             ("LEFTPADDING", (0, 0), (0, -1), 9),
                             ("TOPPADDING", (0, 0), (-1, -1), 5.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5)])
        story += [panel, Spacer(1, 6),
                  Paragraph("Every limitation above is structural: it follows from what a network flow record "
                            "contains, not from this particular dataset.", st["small"])]
        return story

    # ---- two passes: the second one prints the real page numbers in the contents ----
    section_pages: dict[int, int] = {}
    decorate = _make_decorators(section_pages, ctx, review_pending)

    def build_once(story: list, target: object) -> None:
        doc = SimpleDocTemplate(target, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=20 * mm,
                                bottomMargin=20 * mm, title=title, author="SentinelX security layer",
                                subject="Incident risk report", invariant=1)
        doc.build(story, onFirstPage=decorate, onLaterPages=decorate, canvasmaker=_NumberedCanvas)

    if hasattr(out_path, "write"):
        target: object = out_path
    else:
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        target = str(out_path)
    build_once(compose(section_pages), target)
    if hasattr(target, "seek"):
        target.seek(0)
        target.truncate(0)
    build_once(compose(section_pages), target)
    return out_path if hasattr(out_path, "write") else Path(out_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the SentinelX incident risk report (PDF).")
    parser.add_argument("--incidents", help="CSV with columns family and noisy_or (host and time optional)")
    parser.add_argument("--demo", action="store_true", help="use built-in SYNTHETIC incidents (plumbing check)")
    parser.add_argument("--out", default="sentinelx_report.pdf")
    parser.add_argument("--min-probability", type=float, default=0.5)
    parser.add_argument("--top-n", type=int, default=15)
    parser.add_argument("--no-mask", action="store_true", help="show full IP addresses (default masks them)")
    parser.add_argument("--max-mb", type=float, default=50.0, help="refuse input files larger than this")
    parser.add_argument("--ece", type=float, help="calibration error of the probabilities, if known")
    args = parser.parse_args(argv)
    try:
        if args.demo:
            from .demo import make_demo_incidents
            frame, note = make_demo_incidents(), "built-in synthetic demo data"
        elif args.incidents:
            path = Path(args.incidents)
            if path.stat().st_size > args.max_mb * 1024 * 1024:
                raise ValueError(f"input is larger than {args.max_mb:g} MB")
            frame, note = pd.read_csv(path), path.name
        else:
            parser.error("give --incidents FILE or --demo")
        out = build_report(frame, args.out, min_probability=args.min_probability, top_n=args.top_n,
                           mask_ips=not args.no_mask, source_note=note, synthetic=args.demo,
                           calibration_ece=args.ece)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())