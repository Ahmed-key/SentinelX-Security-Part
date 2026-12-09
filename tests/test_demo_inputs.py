import pytest

from sentinelx_grc import demo_inputs, limits, ui


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo_inputs")
    demo_inputs.write_demo_inputs(out)
    return out


def _read(files, name):
    return limits.read_incidents_csv(name, (files / name).read_bytes())


def test_good_file_is_accepted_and_scored(files):
    data = ui.panel_data(_read(files, "01_served_ok.csv"))
    assert data["family_source"] == "predicted" and len(data["register"]) > 0


def test_injection_file_is_accepted_but_neutralised_in_the_download(files):
    data = ui.panel_data(_read(files, "02_formula_injection.csv"))
    csv = ui.register_csv_bytes(data["register"]).decode()
    assert demo_inputs.EVIL_FORMULA not in csv.replace("'" + demo_inputs.EVIL_FORMULA, "")
    assert "'=HYPERLINK" in csv


def test_ground_truth_file_is_refused_in_serving_mode(files):
    df = _read(files, "03_ground_truth_only.csv")
    with pytest.raises(ValueError, match="ground truth"):
        ui.panel_data(df)
    assert ui.panel_data(df, evaluation=True)["family_source"] == "ground_truth"


@pytest.mark.parametrize("name,msg", [("04_probability_out_of_range.csv", "outside"),
                                      ("05_not_really_a_csv.csv", "not plain text"),
                                      ("06_wrong_type.exe", "only")])
def test_bad_files_are_rejected_with_a_reason(files, name, msg):
    with pytest.raises(limits.InputError, match=msg):
        _read(files, name)