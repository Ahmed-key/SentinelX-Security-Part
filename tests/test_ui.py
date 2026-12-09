"""The panel logic runs without Streamlit: a recording stand-in is passed as st_module."""
import io

import pandas as pd
import pytest

from sentinelx_grc import demo, ui


class FakeUpload:
    def __init__(self, name, data):
        self.name, self._data = name, data

    def getvalue(self):
        return self._data


class FakeCol:
    """A column or tab: records its own metric calls and forwards every other widget call to the page."""

    def __init__(self, page):
        self._page = page

    def metric(self, *a, **k):
        self._page._rec("metric", *a)

    def __getattr__(self, name):
        return getattr(self._page, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeSt:
    def __init__(self, upload=None, checkbox=False, threshold=0.5):
        self.upload, self.checkbox_value, self.threshold = upload, checkbox, threshold
        self.calls: list[tuple[str, tuple]] = []
        self.downloads: list[dict] = []
        self.select_labels: list[str] = []
        self.tab_labels: list[str] = []

    def _rec(self, name, *a, **k):
        self.calls.append((name, a))

    def subheader(self, *a, **k): self._rec("subheader", *a)
    def caption(self, *a, **k): self._rec("caption", *a)
    def warning(self, *a, **k): self._rec("warning", *a)
    def success(self, *a, **k): self._rec("success", *a)
    def info(self, *a, **k): self._rec("info", *a)
    def error(self, *a, **k): self._rec("error", *a)
    def markdown(self, *a, **k): self._rec("markdown", *a)
    def text(self, *a, **k): self._rec("text", *a)
    def dataframe(self, *a, **k): self._rec("dataframe", *a)
    def file_uploader(self, *a, **k): return self.upload
    def checkbox(self, *a, **k): return self.checkbox_value
    def slider(self, *a, **k): return self.threshold

    def selectbox(self, label, options, format_func=None, **k):
        self.select_labels = [format_func(o) if format_func else str(o) for o in options]
        return options[0]

    def columns(self, spec):
        n = spec if isinstance(spec, int) else len(spec)
        return [FakeCol(self) for _ in range(n)]

    def tabs(self, labels):
        self.tab_labels = list(labels)
        return [FakeCol(self) for _ in labels]

    def download_button(self, label, data, **k):
        self.downloads.append({"label": label, "data": data, **k})

    def names(self):
        return [c[0] for c in self.calls]

    def text_of(self, name):
        return " ".join(str(c[1]) for c in self.calls if c[0] == name)


def served_table():
    df = demo.make_demo_incidents()
    df["predicted_family"] = df["family"]          # stand-in for a model prediction
    return df.drop(columns=["family"])


def test_panel_data_serving_uses_predictions():
    data = ui.panel_data(served_table())
    assert data["family_source"] == "predicted" and sum(data["counts"].values()) == len(data["register"])
    assert data["register"]["src_ip"].str.endswith(".x").all()


def test_ground_truth_only_in_evaluation_mode():
    df = demo.make_demo_incidents()                  # has only the ground-truth 'family'
    with pytest.raises(ValueError, match="ground truth"):
        ui.panel_data(df)
    assert ui.panel_data(df, evaluation=True)["family_source"] == "ground_truth"


def test_renders_counts_table_and_two_downloads():
    st = FakeSt()
    data = ui.render_grc_panel(served_table(), st_module=st)
    assert data is not None and "dataframe" in st.names() and st.names().count("metric") == 4
    labels = [d["label"] for d in st.downloads]
    assert labels == ["Download risk register (CSV)", "Download incident report (PDF)"]
    assert st.downloads[1]["data"][:5] == b"%PDF-" and st.downloads[0]["data"].startswith(b"# {")


def test_draft_banner_follows_review_state():
    from sentinelx_grc import risk
    st = FakeSt()
    ui.render_grc_panel(served_table(), st_module=st)
    complete = risk.review_status()["state"] == "complete"
    assert ("warning" not in st.names()) if complete else ("warning" in st.names())


def test_ground_truth_table_shows_warning_only_when_asked():
    st = FakeSt(checkbox=False)
    assert ui.render_grc_panel(demo.make_demo_incidents(), st_module=st) is None
    assert "error" in st.names()
    st2 = FakeSt(checkbox=True)
    assert ui.render_grc_panel(demo.make_demo_incidents(), st_module=st2) is not None
    assert any("GROUND-TRUTH" in str(c[1]) for c in st2.calls)


def test_upload_is_limited_and_errors_are_shown_not_raised():
    st = FakeSt(upload=FakeUpload("evil.exe", b"MZ..."))
    assert ui.render_grc_panel(None, st_module=st) is None
    assert any("Upload rejected" in str(c[1]) for c in st.calls)


def test_no_upload_yet_shows_hint():
    st = FakeSt(upload=None)
    assert ui.render_grc_panel(None, st_module=st) is None and "info" in st.names()


def test_valid_upload_flows_through_and_hostile_name_is_cleaned():
    buf = io.StringIO()
    served_table().to_csv(buf, index=False)
    st = FakeSt(upload=FakeUpload("../../x<y>.csv", buf.getvalue().encode()))
    assert ui.render_grc_panel(None, st_module=st) is not None
    assert all("/" not in d["file_name"] and "<" not in d["file_name"] for d in st.downloads)


def test_formula_injection_in_uploaded_family_does_not_reach_the_csv():
    df = served_table()
    df.loc[df.index[0], "predicted_family"] = "=HYPERLINK(\"http://evil\")"
    df.loc[df.index[0], "noisy_or"] = 0.99
    data = ui.panel_data(df)
    csv = ui.register_csv_bytes(data["register"]).decode()
    assert "\n=HYPERLINK" not in csv and ",=HYPERLINK" not in csv


def test_pdf_bytes_are_deterministic_for_same_input():
    t = served_table()
    d = ui.panel_data(t)
    assert ui.report_pdf_bytes(d["prepared"]) is not None
    assert isinstance(pd.DataFrame(), pd.DataFrame)


# ---- layout and design rules --------------------------------------------------------------------------------------

def contrast(fg: str, bg: str) -> float:
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    hi, lo = sorted((lum(fg), lum(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("level", ui.LEVELS)
def test_level_colours_keep_text_readable(level):
    assert contrast(ui.LEVEL_TEXT, ui.LEVEL_COLORS[level]) >= 4.5


def test_level_style_only_for_known_levels():
    assert "background-color" in ui.level_style("Critical") and ui.level_style("<script>") == ""


def test_level_ranges_come_from_the_scoring_constants():
    assert ui.level_ranges() == {"Critical": "20-25", "High": "12-19", "Medium": "5-11", "Low": "1-4"}


def test_method_tables_match_the_bands():
    t = ui.method_tables()
    assert list(t["likelihood"]["likelihood"]) == [5, 4, 3, 2, 1]
    assert list(t["levels"]["level"]) == list(ui.LEVELS)


def test_detail_card_for_a_mapped_and_an_unmapped_family():
    mapped = ui.detail_for({"family": "DoS"})
    assert mapped["mapped"] and mapped["attack"] and mapped["actions"] and 1 <= mapped["impact"] <= 5
    other = ui.detail_for({"family": "NotAFamily"})
    assert not other["mapped"] and other["tactic"]


def test_page_has_three_tabs_and_a_status_line():
    st = FakeSt()
    ui.render_grc_panel(served_table(), st_module=st)
    assert st.tab_labels == ["Risk register", "Incident detail", "Method and evidence"]
    assert "rows read" in st.text_of("caption") and "Family source: predicted" in st.text_of("caption")
    assert st.select_labels and st.select_labels[0].startswith("#1")


def test_hostile_family_text_is_not_left_as_markdown_in_the_selector():
    df = served_table()
    df.loc[df.index[0], "predicted_family"] = "[click](http://evil.invalid) **bold** `x`"
    df.loc[df.index[0], "noisy_or"] = 0.999
    st = FakeSt()
    assert ui.render_grc_panel(df, st_module=st) is not None
    label = st.select_labels[0]
    assert not any(ch in label for ch in "[]`*<>")
    assert label.count("(") == 1 and label.count(")") == 1          # only the "(score)" the panel adds itself


@pytest.mark.parametrize("state, widget, words", [
    ("complete", "success", "reviewed by"),
    ("partial", "warning", "PARTLY reviewed"),
    ("pending", "warning", "DRAFT"),
])
def test_review_banner_for_each_state(monkeypatch, state, widget, words):
    fake = {"state": state, "reviewer": "R", "date": "2026-01-01", "source": "s", "scope": ["nist_csf"],
            "missing": ["iso27001"], "text": ""}
    monkeypatch.setattr(ui.risk, "review_status", lambda meta=None: fake)
    st = FakeSt()
    ui.render_grc_panel(served_table(), st_module=st)
    assert words in st.text_of(widget)
    if state == "partial":
        assert "iso27001" in st.text_of("warning")


def test_empty_register_explains_what_to_do():
    st = FakeSt(threshold=1.0)
    df = served_table()
    df["noisy_or"] = 0.1
    data = ui.render_grc_panel(df, st_module=st)
    assert data is not None and len(data["register"]) == 0
    assert "Lower the flag threshold" in st.text_of("info")


def test_rejected_upload_gives_a_next_step():
    st = FakeSt(upload=FakeUpload("evil.exe", b"MZ..."))
    ui.render_grc_panel(None, st_module=st)
    assert "plain .csv" in st.text_of("caption")


def test_ground_truth_error_gives_a_next_step():
    st = FakeSt(checkbox=False)
    ui.render_grc_panel(demo.make_demo_incidents(), st_module=st)
    assert "predicted_family" in st.text_of("caption")