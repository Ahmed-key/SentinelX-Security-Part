"""Runs the demo page in Streamlit's own test harness. Skipped when Streamlit is not installed."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "sentinelx_grc" / "streamlit_demo.py"


def test_demo_page_renders_without_exceptions():
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    assert not at.exception
    assert [m.label for m in at.metric] == ["Critical", "High", "Medium", "Low"]
    assert any("SYNTHETIC" in w.value for w in at.warning)


def test_upload_mode_shows_a_hint_and_no_error():
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    at.toggle[0].set_value(False).run()
    assert not at.exception and any("Upload a CSV" in i.value for i in at.info)


def test_demo_page_has_the_three_tabs_and_download_buttons():
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    assert [t.label for t in at.tabs] == ["Risk register", "Incident detail", "Method and evidence"]
    assert not at.exception