"""Documents must not carry hand-written speed claims; the measured file is the only source for timings."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HAND_WRITTEN = re.compile(r"half a second|0\.5 ?s\b|\d+ times faster|~\s*\d+\s*times", re.IGNORECASE)


def test_no_hand_written_speed_claims_in_readme_or_methodology():
    for rel in ("README.md", "docs/grc_methodology.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert not HAND_WRITTEN.search(text), rel


def test_benchmark_file_if_present_is_labelled_synthetic_and_complete():
    path = ROOT / "docs" / "grc" / "benchmark.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "SYNTHETIC" in data["label"] and data["machine"]["python"] and data["results"]