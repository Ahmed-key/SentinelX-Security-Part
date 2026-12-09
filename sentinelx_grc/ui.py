"""Streamlit panel for the GRC layer. The AI side's app calls `render_grc_panel(...)`; nothing here edits that app.

Streamlit is imported inside the function, so tests and the CLI run without it. All logic that can be tested
without a screen is in plain functions (`panel_data`, `detail_for`, `level_ranges`, `method_tables`);
`render_grc_panel` only draws.

    from sentinelx_grc.ui import render_grc_panel
    render_grc_panel(incidents_df)          # a table the app already has (needs 'predicted_family' when serving)
    render_grc_panel()                      # the panel offers an upload instead

Layout (read top to bottom): review status, input and settings, one line saying what was read, level counts,
then three tabs: the risk register, the detail of one incident, and the method with its evidence tags.

Safety rules kept here (see docs/threat_model.md): no raw HTML is ever passed to Streamlit, and any text that
came from an uploaded file is shown with `st.text` or inside a table, never through Markdown.
"""
from __future__ import annotations

import io
from collections.abc import Callable, Mapping
from typing import Any

import pandas as pd

from . import adapter, export, limits, risk
from .report import build_report
from .sanitize import safe_text

LEVELS = ("Critical", "High", "Medium", "Low")
# Cell colours for the level column. The level NAME is always printed too, so colour is never the only cue.
# Every pair is white text on a dark fill; tests check the contrast ratio is at least 4.5.
LEVEL_COLORS = {"Critical": "#B91C1C", "High": "#C2410C", "Medium": "#A16207", "Low": "#166534"}
LEVEL_TEXT = "#FFFFFF"
DETAIL_ROWS = 25


def panel_data(df: pd.DataFrame, *, evaluation: bool = False, predicted_col: str = "predicted_family",
               min_probability: float = 0.5, mask_ips: bool = True) -> dict[str, Any]:
    """Everything the panel shows, computed without any UI. Raises ValueError (InputError) on a bad table."""
    use_pred = predicted_col if predicted_col in df.columns else None
    prepared = adapter.prepare(df, predicted_family_col=use_pred, evaluation=evaluation and use_pred is None)
    register = export.build_register(prepared, min_probability=min_probability, mask_ips=mask_ips)
    counts = {lvl: int((register["risk_level"] == lvl).sum()) for lvl in LEVELS}
    return {"prepared": prepared, "register": register, "counts": counts,
            "family_source": prepared.attrs.get("family_source", "unknown"),
            "review": risk.review_status(), "rows": len(df)}


def level_ranges() -> dict[str, str]:
    """Score range of every level, read from the scoring constants (so the panel can not drift from the code)."""
    top = (len(risk.LIKELIHOOD_BANDS) + 1) ** 2            # 5 likelihood levels x impact up to 5
    ranges, upper = {}, top
    for lower, name in risk.LEVELS:
        ranges[name] = f"{lower}-{upper}"
        upper = lower - 1
    ranges["Low"] = f"1-{upper}"
    return ranges


def level_style(level: object) -> str:
    """CSS for one cell of the level column; unknown values get no style."""
    color = LEVEL_COLORS.get(str(level))
    return f"background-color: {color}; color: {LEVEL_TEXT}; font-weight: 600" if color else ""


def detail_for(row: Mapping[str, Any], mapping: dict | None = None) -> dict[str, Any]:
    """The reference card of one register row. A family without a mapping entry uses the OtherAttack fallback."""
    mapping = mapping if mapping is not None else risk.load_mapping()
    family = str(row.get("family", ""))
    mapped = family in mapping
    entry = mapping[family if mapped else risk.FALLBACK]
    return {
        "family": family, "mapped": mapped, "tactic": entry["tactic"],
        "attack": [f"{m['id']} {m['name']}" for m in entry["mitre"]],
        "nist_csf": list(entry["nist_csf"]), "iso27001": list(entry["iso27001"]),
        "impact": entry["impact"], "cia": list(entry["cia"]),
        "rationale": entry["rationale"], "limit": entry["flow_evidence_limit"],
        "actions": list(entry["recommended_actions"]),
    }


def method_tables() -> dict[str, pd.DataFrame]:
    """The scoring rules as small tables, read from the scoring constants."""
    bands = [{"noisy_or at least": lower, "likelihood": level} for lower, level in risk.LIKELIHOOD_BANDS]
    bands.append({"noisy_or at least": 0.0, "likelihood": 1})
    ranges = level_ranges()
    return {"likelihood": pd.DataFrame(bands),
            "levels": pd.DataFrame([{"level": lvl, "risk score": ranges[lvl]} for lvl in LEVELS])}


def register_csv_bytes(register: pd.DataFrame, synthetic: bool = False) -> bytes:
    buf = io.BytesIO()
    export.export_register(register, buf, fmt="csv", synthetic=synthetic)
    return buf.getvalue()


def report_pdf_bytes(prepared: pd.DataFrame, *, min_probability: float = 0.5, mask_ips: bool = True,
                     source_note: str = "") -> bytes:
    buf = io.BytesIO()
    build_report(prepared, buf, min_probability=min_probability, mask_ips=mask_ips, source_note=source_note)
    return buf.getvalue()


# ---- drawing helpers: newer Streamlit options are used when present, plain calls otherwise ----------------------------

def _call(fn: Callable[..., Any], *args: Any, optional: Mapping[str, Any] | None = None, **kwargs: Any) -> Any:
    """Call `fn` with the optional keyword arguments; retry without them on an older Streamlit that rejects them."""
    try:
        return fn(*args, **kwargs, **(optional or {}))
    except TypeError:
        return fn(*args, **kwargs)


def _review_banner(st: Any, rev: dict) -> None:
    scope = ", ".join(rev["scope"]) or "nothing yet"
    if rev["state"] == "complete":
        _call(st.success, f"Mapping reviewed by {rev['reviewer']} on {rev['date']}. Scope: {scope}.",
              optional={"icon": ":material/verified:"})
    elif rev["state"] == "partial":
        _call(st.warning, f"Mapping is PARTLY reviewed ({rev['reviewer']}, {rev['date']}). "
                          f"Still unreviewed: {', '.join(rev['missing'])}. Treat those references as unverified.",
              optional={"icon": ":material/rule:"})
    else:
        _call(st.warning, f"Mapping is a DRAFT ({rev['state']} human review). Treat the references as unverified.",
              optional={"icon": ":material/rule:"})


def _styled(register: pd.DataFrame) -> Any:
    """Register with the level column coloured; falls back to the plain table if styling is not available."""
    shown = register.head(200)
    try:
        style = shown.style
        apply = getattr(style, "map", None) or style.applymap          # `map` needs pandas >= 2.1
        return apply(level_style, subset=["risk_level"])
    except (AttributeError, KeyError, TypeError, ValueError, ImportError):   # cosmetic only; never block the table
        return shown


def _draw_register(st: Any, register: pd.DataFrame) -> None:
    config = None
    cc = getattr(st, "column_config", None)
    if cc is not None:
        try:
            config = {"noisy_or": cc.ProgressColumn("noisy_or", min_value=0.0, max_value=1.0, format="%.2f",
                                                    help="Probability that the window holds an attack"),
                      "risk_level": cc.TextColumn("risk_level", help="Level name; colour is only a second cue")}
        except (AttributeError, TypeError, ValueError):
            config = None
    kwargs: dict[str, Any] = {"hide_index": True}
    if config:
        kwargs["column_config"] = config
    table = _styled(register)
    try:
        _call(st.dataframe, table, optional={"width": "stretch"}, **kwargs)           # Streamlit >= 1.50
    except TypeError:
        st.dataframe(table, use_container_width=True)                                   # older Streamlit
    if len(register) > 200:
        st.caption(f"Showing the first 200 of {len(register)} rows. The CSV download has all of them.")


_MARKDOWN_CHARS = str.maketrans({c: "" for c in "[]()`*_~$<>\\|!"})


def _plain(value: object, max_len: int = 40) -> str:
    """Text from an uploaded file for a widget label: sanitised and stripped of Markdown characters."""
    return safe_text(value, max_len, False).translate(_MARKDOWN_CHARS)


def _draw_detail(st: Any, register: pd.DataFrame, mapping: dict) -> None:
    top = register.head(DETAIL_ROWS).reset_index(drop=True)
    labels = [f"#{i + 1}  {r.risk_level} ({r.risk_score})  {_plain(r.family)}  {_plain(r.src_ip, 45)}  {_plain(r.window_start, 30)}"
              for i, r in top.iterrows()]
    pick = st.selectbox("Incident", list(range(len(top))), format_func=lambda i: labels[i],
                        help=f"The {len(top)} highest-risk rows of the register")
    card = detail_for(top.iloc[int(pick)].to_dict(), mapping)
    st.text(f"Family: {safe_text(card['family'], 60, False)}   Tactic: {card['tactic']}   "
            f"Impact: {card['impact']} of 5 (declared)   CIA: {', '.join(card['cia'])}")
    if not card["mapped"]:
        _call(st.warning, "This family has no entry in the mapping. The OtherAttack fallback is used, so the "
                          "references below are generic.", optional={"icon": ":material/help:"})
    left, right = st.columns(2)
    left.markdown("**ATT&CK**\n\n" + "\n".join(f"- {a}" for a in card["attack"]))
    right.markdown("**Controls**\n\n- NIST CSF 2.0: " + ", ".join(card["nist_csf"])
                   + "\n- ISO/IEC 27001:2022: " + ", ".join(card["iso27001"]))
    st.markdown("**Why this impact** (declared by the team)\n\n" + card["rationale"])
    st.markdown("**What a flow record can not tell you**\n\n" + card["limit"])
    st.markdown("**Recommended actions**\n\n" + "\n".join(f"{i}. {a}" for i, a in enumerate(card["actions"], 1)))


def _draw_method(st: Any) -> None:
    tables = method_tables()
    st.markdown("Risk = likelihood x impact. Likelihood is a fixed banding of `noisy_or`, the probability that the "
                "window holds an attack (not the probability of the named family). Impact is declared per family.")
    left, right = st.columns(2)
    left.markdown("**Likelihood bands**")
    left.dataframe(tables["likelihood"], hide_index=True)
    right.markdown("**Risk levels**")
    right.dataframe(tables["levels"], hide_index=True)
    st.markdown("**Evidence behind the references**")
    evidence = risk.load_meta().get("evidence", {})
    st.dataframe(pd.DataFrame({"reference": list(evidence), "evidence": [str(v) for v in evidence.values()]}),
                 hide_index=True)
    st.caption("RAN = run against the source; SRC = read from the source; RECALL = written from memory; "
               "DECLARED = a team decision no source can verify.")


def render_grc_panel(incidents: pd.DataFrame | None = None, *, st_module: Any = None, allow_upload: bool = True,
                     key: str = "grc") -> dict[str, Any] | None:
    """Draw the panel. Returns the panel data, or None when there is nothing to show yet."""
    st = st_module
    if st is None:
        import streamlit as st
    st.subheader("Governance and risk")
    _review_banner(st, risk.review_status())

    df, name = incidents, "incidents"
    if df is None and allow_upload:
        up = st.file_uploader("Incident table (CSV)", type=["csv"], key=f"{key}_upload",
                              help="CSV only, up to 25 MB. The file is read in memory and is not stored.")
        if up is None:
            st.info("Upload a CSV with columns predicted_family, noisy_or, src_ip, window_start.")
            return None
        try:
            name = limits.safe_filename(up.name)
            df = limits.read_incidents_csv(up.name, up.getvalue())
        except limits.InputError as exc:
            _call(st.error, f"Upload rejected: {exc}", optional={"icon": ":material/block:"})
            st.caption("Check that it is a plain .csv with a header row, the columns above, and noisy_or between 0 and 1.")
            return None
    if df is None:
        st.info("No incident table supplied.")
        return None

    c_thr, c_mask, c_eval = st.columns([3, 1, 2])
    threshold = float(c_thr.slider("Flag threshold (probability)", 0.0, 1.0, 0.5, 0.05, key=f"{key}_thr",
                                   help="Only incidents with noisy_or at or above this value enter the register"))
    mask = bool(c_mask.checkbox("Mask IP addresses", value=True, key=f"{key}_mask"))
    evaluation = False
    if "predicted_family" not in df.columns:
        evaluation = bool(c_eval.checkbox("Labelled evaluation data (use the ground-truth family)",
                                          value=False, key=f"{key}_eval"))
    try:
        data = panel_data(df, evaluation=evaluation, min_probability=threshold, mask_ips=mask)
    except ValueError as exc:
        _call(st.error, f"Can not score this table: {exc}", optional={"icon": ":material/block:"})
        if "ground truth" in str(exc):
            st.caption("The table has only the ground-truth family. Add a predicted_family column, or tick "
                       "'Labelled evaluation data' if this really is labelled data.")
        return None

    register = data["register"]
    if data["family_source"] == "ground_truth":
        _call(st.warning, "Risk is computed from GROUND-TRUTH labels: evaluation only, not a serving result.",
              optional={"icon": ":material/science:"})
    st.caption(f"{data['rows']} rows read, {len(register)} incidents at or above {threshold:.2f}. "
               f"Family source: {data['family_source']}.")

    ranges = level_ranges()
    for col, lvl in zip(st.columns(len(LEVELS)), LEVELS, strict=True):
        _call(col.metric, lvl, data["counts"][lvl], optional={"help": f"Risk score {ranges[lvl]}", "border": True})

    if register.empty:
        st.info("No incident reaches the threshold. Lower the flag threshold to see more.")
    tab_register, tab_detail, tab_method = st.tabs(["Risk register", "Incident detail", "Method and evidence"])
    with tab_register:
        if not register.empty:
            _draw_register(st, register)
        d1, d2 = st.columns(2)
        _call(d1.download_button, "Download risk register (CSV)", register_csv_bytes(register),
              file_name=f"{name}_risk_register.csv", mime="text/csv", key=f"{key}_dl_csv",
              optional={"icon": ":material/download:"})
        _call(d2.download_button, "Download incident report (PDF)",
              report_pdf_bytes(data["prepared"], min_probability=threshold, mask_ips=mask,
                               source_note=f"uploaded table, {data['rows']} rows"),
              file_name=f"{name}_incident_report.pdf", mime="application/pdf", key=f"{key}_dl_pdf",
              optional={"icon": ":material/picture_as_pdf:"})
    with tab_detail:
        if register.empty:
            st.info("Nothing to show: the register is empty.")
        else:
            _draw_detail(st, register, risk.load_mapping())
    with tab_method:
        _draw_method(st)
    return data