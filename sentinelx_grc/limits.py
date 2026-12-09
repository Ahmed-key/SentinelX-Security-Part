"""Input limits for anything a person uploads. Fail closed, say why, never partially accept.

Defaults are deliberately modest for a course-project demo. A CSV is parsed with a row cap (the parser stops
at MAX_ROWS + 1 rows), so a hostile file can not make the process read it all. Only plain CSV is accepted: no
archives, so there is nothing to decompress and no zip-bomb path.
"""
from __future__ import annotations

import csv
import io
import re

import pandas as pd

from . import adapter

MAX_BYTES = 25 * 1024 * 1024
MAX_ROWS = 500_000
MAX_COLUMNS = 60
MAX_CELL_CHARS = 2_000
ALLOWED_SUFFIXES = (".csv",)
_BAD_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"%PDF", b"MZ", b"\x7fELF", b"Rar!")


class InputError(ValueError):
    """The upload breaks a limit or the incident-table contract. The message is safe to show to the user."""


def safe_filename(name: str, max_len: int = 80) -> str:
    """A name that is safe to show and to use in a download: base name only, letters digits . _ - space."""
    base = re.split(r"[\\/]", str(name))[-1]
    base = re.sub(r"[^A-Za-z0-9 ._-]", "_", base).strip(" .")
    return (base or "upload")[:max_len]


def check_upload(name: str, data: bytes) -> None:
    """Raise InputError unless the name and the bytes look like an acceptable CSV."""
    if not isinstance(data, (bytes, bytearray)):
        raise InputError("upload must be bytes")
    if not str(name).lower().endswith(ALLOWED_SUFFIXES):
        raise InputError(f"only {', '.join(ALLOWED_SUFFIXES)} files are accepted")
    if len(data) == 0:
        raise InputError("the file is empty")
    if len(data) > MAX_BYTES:
        raise InputError(f"the file is {len(data) / 1e6:.1f} MB; the limit is {MAX_BYTES / 1e6:.0f} MB")
    if data.startswith(_BAD_MAGIC) or b"\x00" in data[:4096]:
        raise InputError("the file is not plain text CSV (archive, binary or executable content)")


def _check_shape(data: bytes, skip: int) -> None:
    """Rows must have as many fields as the header. pandas would silently turn extra fields into an index."""
    try:
        head = data[:65536].decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        head = data[:65536].decode("utf-8-sig", errors="ignore")      # cut in the middle of a character
    rows = list(csv.reader(io.StringIO(head)))[skip:]
    if rows and any(len(r) != len(rows[0]) for r in rows[1:-1] or rows[1:]):
        raise InputError("rows have a different number of fields than the header")


def read_incidents_csv(name: str, data: bytes) -> pd.DataFrame:
    """Parse an uploaded CSV into a DataFrame under every limit, or raise InputError."""
    check_upload(name, data)
    text = io.BytesIO(data)
    first = data.split(b"\n", 1)[0]
    skip = 1 if first.startswith(b"#") else 0           # our own export puts a status comment on line 1
    _check_shape(data, skip)
    try:
        df = pd.read_csv(text, encoding="utf-8-sig", skiprows=skip, nrows=MAX_ROWS + 1, low_memory=False,
                         on_bad_lines="error")
    except (UnicodeDecodeError, pd.errors.ParserError, pd.errors.EmptyDataError) as exc:
        raise InputError(f"the CSV can not be parsed ({type(exc).__name__})") from exc
    if len(df) > MAX_ROWS:
        raise InputError(f"more than {MAX_ROWS:,} rows; split the file")
    if df.shape[1] > MAX_COLUMNS:
        raise InputError(f"{df.shape[1]} columns; the limit is {MAX_COLUMNS}")
    for col in df.select_dtypes(include=["object", "string"]).columns:
        if df[col].astype(str).str.len().max() > MAX_CELL_CHARS:
            raise InputError(f"a cell in column '{safe_filename(col)}' is longer than {MAX_CELL_CHARS} characters")
    problems = adapter.contract_problems(df, family_col="family" if "family" in df.columns else "predicted_family")
    if "predicted_family" not in df.columns and "family" not in df.columns:
        raise InputError("the table needs a 'predicted_family' column (or 'family' for labelled evaluation data)")
    if "noisy_or" not in df.columns:
        raise InputError("the table needs a 'noisy_or' column")
    bad = [p for p in problems if "noisy_or" in p]
    if bad:
        raise InputError("; ".join(bad))
    return df