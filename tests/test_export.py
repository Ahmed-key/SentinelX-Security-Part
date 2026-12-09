import io
import json

import pandas as pd
import pytest

from sentinelx_grc import demo, export


@pytest.fixture(scope="module")
def register():
    return export.build_register(demo.make_demo_incidents())


def test_register_sorted_masked_and_complete(register):
    assert list(register.columns) == export.COLUMNS
    assert register["risk_score"].is_monotonic_decreasing
    assert register["src_ip"].str.endswith(".x").all()
    assert (register["noisy_or"] >= 0.5).all()


def test_unmasked_only_on_request():
    reg = export.build_register(demo.make_demo_incidents(), mask_ips=False)
    assert not reg["src_ip"].str.endswith(".x").all()


def test_csv_header_carries_status_and_is_readable(register):
    buf = io.BytesIO()
    n = export.export_register(register, buf, fmt="csv", synthetic=True)
    text = buf.getvalue().decode("utf-8")
    assert text.startswith("# {") and '"synthetic": true' in text and '"review_state"' in text
    back = pd.read_csv(io.StringIO(text), comment="#")
    assert len(back) == n and list(back.columns) == export.COLUMNS


def test_json_has_meta_and_rows(register):
    buf = io.BytesIO()
    export.export_register(register, buf, fmt="json")
    data = json.loads(buf.getvalue())
    assert data["_meta"]["review_state"] in ("pending", "partial", "complete")
    assert len(data["incidents"]) == len(register)


def test_formula_injection_is_neutralised_in_every_text_column():
    reg = pd.DataFrame({c: ['=HYPERLINK("http://x")'] for c in export.COLUMNS})
    buf = io.BytesIO()
    export.export_register(reg, buf, fmt="csv")
    row = buf.getvalue().decode().split("\n")[2]
    assert row.count("'=HYPERLINK") == len(export.COLUMNS)


def test_hostile_family_name_cannot_inject():
    df = demo.make_demo_incidents()
    df.loc[df.index[df["family"].notna()][0], "family"] = "=cmd|' /C calc'!A0"
    reg = export.build_register(df, min_probability=0.0)
    buf = io.BytesIO()
    export.export_register(reg, buf, fmt="csv")
    assert "'=cmd" in buf.getvalue().decode()


def test_rejects_bad_suffix_folder_and_format(register, tmp_path):
    with pytest.raises(ValueError):
        export.export_register(register, tmp_path / "x.exe")
    with pytest.raises(ValueError):
        export.export_register(register, tmp_path / "missing" / "x.csv")
    with pytest.raises(ValueError):
        export.export_register(register, io.BytesIO(), fmt="xlsx")


def test_writes_file(register, tmp_path):
    out = tmp_path / "r.csv"
    assert export.export_register(register, out) == len(register)
    assert out.exists()