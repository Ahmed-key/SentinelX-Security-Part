"""Neutralise untrusted text before it reaches a spreadsheet export, a PDF or the UI.

Threat model rows T1 (formula injection) and T2 (text injection into the report). Uploaded CSV cells
(labels, IP columns, anything copied from user data) are untrusted. These helpers are pure functions,
so any exporter or report builder can call them; none of them is wired into an exporter yet because the
application does not exist.

Rules, in short:
* ``neutralize_cell``: a TEXT cell that starts with ``=``, ``+``, ``-`` or ``@`` (also after leading
  whitespace) or with a tab or carriage return gets a leading single quote, so a spreadsheet shows it as text
  (OWASP CSV-injection guidance). Real numbers are left alone. A text cell such as "-5" is also prefixed, so
  keep numeric data in numeric dtypes.
* ``safe_text``: for PDF paragraphs and UI labels. Removes control characters, collapses whitespace, limits
  the length and escapes ``& < >`` so ReportLab or HTML do not read uploaded text as markup.
"""
from __future__ import annotations

import html
import ipaddress
import math
import re

import pandas as pd

FORMULA_STARTS = ("=", "+", "-", "@")
_LEADING_SPACE = " \t\r\n\x0b\x0c"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SPACES = re.compile(r"\s+")


def neutralize_cell(value: object) -> object:
    """Return `value`, prefixed with a single quote if a spreadsheet could run it as a formula."""
    if not isinstance(value, str):
        return value
    if value[:1] in ("\t", "\r") or value.lstrip(_LEADING_SPACE)[:1] in FORMULA_STARTS:
        return "'" + value
    return value


def sanitize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Copy of `df` with text cells and text column names neutralised; numeric columns untouched."""
    out = df.copy()
    out.columns = [neutralize_cell(c) for c in out.columns]
    for column in out.columns:
        series = out[column]
        if pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series):
            out[column] = series.map(neutralize_cell)
    return out


def safe_text(value: object, max_len: int = 200, escape: bool = True) -> str:
    """Plain, bounded text for a PDF paragraph or a UI label."""
    if max_len < 4:
        raise ValueError("max_len must be at least 4")
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return ""
    text = _SPACES.sub(" ", _CONTROL.sub(" ", str(value))).strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return html.escape(text, quote=False) if escape else text


def mask_ip(value: object) -> str:
    """Coarsen an IP address for reports: 192.168.10.5 -> 192.168.10.x, IPv6 keeps the first 3 groups.

    Uploaded flows carry real addresses (threat model T6). The report masks them by default; anything that
    is not an IP address is returned as bounded plain text, never as an address.
    """
    text = "" if value is None or (isinstance(value, float) and math.isnan(value)) else str(value).strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return safe_text(text, max_len=40, escape=False)
    if address.version == 4:
        return ".".join(text.split(".")[:3]) + ".x"
    return ":".join(address.exploded.split(":")[:3]) + "::x"