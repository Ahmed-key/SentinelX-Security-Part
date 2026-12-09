import pytest

from sentinelx_grc import limits

GOOD = b"predicted_family,noisy_or,src_ip,window_start\nDoS,0.9,10.0.0.1,2026-01-01\nPortScan,0.6,10.0.0.2,2026-01-01\n"


def test_good_csv_is_parsed():
    df = limits.read_incidents_csv("incidents.csv", GOOD)
    assert list(df["predicted_family"]) == ["DoS", "PortScan"]


def test_our_own_export_header_comment_is_skipped():
    df = limits.read_incidents_csv("r.csv", b'# {"synthetic": true}\n' + GOOD)
    assert len(df) == 2


@pytest.mark.parametrize("name,data,msg", [
    ("x.exe", GOOD, "only"),
    ("x.csv", b"", "empty"),
    ("x.csv", b"PK\x03\x04" + b"0" * 100, "not plain text"),
    ("x.csv", b"\x7fELF" + b"0" * 100, "not plain text"),
    ("x.csv", b"a,b\x00,c\n1,2,3\n", "not plain text"),
    ("x.csv", b"%PDF-1.7 ...", "not plain text"),
])
def test_rejects_wrong_type_or_content(name, data, msg):
    with pytest.raises(limits.InputError, match=msg):
        limits.read_incidents_csv(name, data)


def test_rejects_too_large(monkeypatch):
    monkeypatch.setattr(limits, "MAX_BYTES", 50)
    with pytest.raises(limits.InputError, match="limit"):
        limits.read_incidents_csv("x.csv", GOOD)


def test_rejects_too_many_rows_and_columns(monkeypatch):
    monkeypatch.setattr(limits, "MAX_ROWS", 1)
    with pytest.raises(limits.InputError, match="rows"):
        limits.read_incidents_csv("x.csv", GOOD)
    monkeypatch.setattr(limits, "MAX_ROWS", 100)
    monkeypatch.setattr(limits, "MAX_COLUMNS", 3)
    with pytest.raises(limits.InputError, match="columns"):
        limits.read_incidents_csv("x.csv", GOOD)


def test_rejects_huge_cell(monkeypatch):
    monkeypatch.setattr(limits, "MAX_CELL_CHARS", 5)
    with pytest.raises(limits.InputError, match="longer"):
        limits.read_incidents_csv("x.csv", GOOD)


def test_rejects_missing_columns_and_bad_probability():
    with pytest.raises(limits.InputError, match="noisy_or"):
        limits.read_incidents_csv("x.csv", b"predicted_family,src_ip\nDoS,1.1.1.1\n")
    with pytest.raises(limits.InputError, match="predicted_family"):
        limits.read_incidents_csv("x.csv", b"noisy_or,src_ip\n0.5,1.1.1.1\n")
    with pytest.raises(limits.InputError, match="outside"):
        limits.read_incidents_csv("x.csv", GOOD.replace(b"0.9", b"1.9"))


def test_ragged_csv_is_rejected_not_guessed():
    with pytest.raises(limits.InputError, match="number of fields"):
        limits.read_incidents_csv("x.csv", b"predicted_family,noisy_or\nDoS,0.9,extra,more\n")


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"), ("C:\\Users\\a\\x.csv", "x.csv"), ("a<b>|c.csv", "a_b__c.csv"),
    ("", "upload"), ("...", "upload"), ("x" * 500 + ".csv", "x" * 80),
])
def test_safe_filename(raw, expected):
    assert limits.safe_filename(raw) == expected