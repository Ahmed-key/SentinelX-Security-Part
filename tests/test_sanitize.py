import numpy as np
import pandas as pd
import pytest

from sentinelx_grc.sanitize import FORMULA_STARTS, mask_ip, neutralize_cell, safe_text, sanitize_dataframe

HOSTILE = [
    "=cmd|' /C calc'!A0", "=1+1", "+1+1", "-2+3", "@SUM(1+1)",
    "\t=1+1", "\r=1+1", " =1+1", "  \t+1", "\n-1",
]


@pytest.mark.parametrize("cell", HOSTILE)
def test_hostile_text_is_prefixed(cell):
    out = neutralize_cell(cell)
    assert out == "'" + cell
    assert out.lstrip(" \t\r\n\x0b\x0c")[:1] not in FORMULA_STARTS


@pytest.mark.parametrize("cell", ["PortScan", "192.168.10.5", "a=b", "x+y", "BENIGN", "", " ", "'=1"])
def test_harmless_text_is_unchanged(cell):
    assert neutralize_cell(cell) == cell


@pytest.mark.parametrize("value", [5, -5, 3.14, -0.5, True, None, float("nan")])
def test_non_text_values_are_untouched(value):
    out = neutralize_cell(value)
    assert out is value or (isinstance(value, float) and np.isnan(out))


def test_dataframe_cells_and_headers_are_neutralised_numbers_kept():
    df = pd.DataFrame({
        "label": ["PortScan", "=HYPERLINK(\"http://x\")"],
        "=bad_header": ["a", "b"],
        "score": [-1.5, 2.0],
        "mixed": ["+1", 7],
    })
    out = sanitize_dataframe(df)
    assert list(out.columns) == ["label", "'=bad_header", "score", "mixed"]
    assert out.loc[1, "label"].startswith("'=")
    assert out.loc[0, "mixed"] == "'+1" and out.loc[1, "mixed"] == 7
    assert out["score"].tolist() == [-1.5, 2.0]
    assert df.loc[1, "label"].startswith("=")  # input not modified


def test_safe_text_strips_control_characters_and_collapses_space():
    assert safe_text("a\x00b\x1bc\td\r\ne") == "a b c d e"
    assert safe_text("  many   spaces  ") == "many spaces"


def test_safe_text_escapes_markup():
    out = safe_text("<b>bold</b> & <script>alert(1)</script>")
    assert "<" not in out and ">" not in out
    assert "&lt;script&gt;" in out and "&amp;" in out
    assert safe_text("<i>", escape=False) == "<i>"


def test_safe_text_limits_length_before_escaping():
    out = safe_text("x" * 500, max_len=20)
    assert out == "x" * 17 + "..." and len(out) == 20
    assert safe_text("<" * 100, max_len=10, escape=False) == "<" * 7 + "..."


@pytest.mark.parametrize("value", [None, float("nan")])
def test_safe_text_empty_for_missing(value):
    assert safe_text(value) == ""


def test_safe_text_rejects_tiny_limit():
    with pytest.raises(ValueError):
        safe_text("abc", max_len=3)


def test_safe_text_handles_non_strings():
    assert safe_text(42) == "42" and safe_text(["a", "b"]) == "['a', 'b']"


@pytest.mark.parametrize("raw, masked", [
    ("192.168.10.5", "192.168.10.x"),
    ("  172.16.0.1 ", "172.16.0.x"),
    ("2001:db8:85a3::8a2e:370:7334", "2001:0db8:85a3::x"),
    ("::1", "0000:0000:0000::x"),
])
def test_mask_ip(raw, masked):
    assert mask_ip(raw) == masked


@pytest.mark.parametrize("raw", ["not an ip", "=cmd|calc", "999.1.1.1", "", None, float("nan")])
def test_mask_ip_never_returns_a_fake_address(raw):
    out = mask_ip(raw)
    assert not out.endswith(".x") or out == ""
    assert len(out) <= 40


def test_mask_ip_bounds_long_text():
    assert len(mask_ip("A" * 300)) == 40