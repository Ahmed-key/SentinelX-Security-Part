"""Guards the safe defaults of the demo page so a later edit can not quietly widen them."""
from pathlib import Path

import tomllib

from sentinelx_grc import limits

ROOT = Path(__file__).resolve().parents[1]


def _cfg():
    with open(ROOT / ".streamlit" / "config.toml", "rb") as stream:
        return tomllib.load(stream)


def test_streamlit_listens_on_localhost_only_with_xsrf_and_no_telemetry():
    cfg = _cfg()
    assert cfg["server"]["address"] == "127.0.0.1"
    assert cfg["server"]["enableXsrfProtection"] is True
    assert cfg["browser"]["gatherUsageStats"] is False


def test_streamlit_upload_cap_matches_the_code_limit():
    assert _cfg()["server"]["maxUploadSize"] * 1024 * 1024 == limits.MAX_BYTES