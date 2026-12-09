"""Stand-alone demo page for the GRC panel:  streamlit run sentinelx_grc/streamlit_demo.py

Shows the panel on SYNTHETIC demo data by default, or on a CSV you upload. Not the team's app: the AI side calls
`render_grc_panel` from its own page.
"""
import streamlit as st

from sentinelx_grc import demo
from sentinelx_grc.ui import render_grc_panel

st.set_page_config(page_title="SentinelX GRC", layout="wide")
st.title("SentinelX: governance and risk panel")
use_demo = st.toggle("Use SYNTHETIC demo data", value=True)
if use_demo:
    st.warning("SYNTHETIC DEMO DATA: nothing below is a result on real traffic.")
    table = demo.make_demo_incidents()
    table["predicted_family"] = table["family"]
    render_grc_panel(table.drop(columns=["family"]), key="demo")
else:
    render_grc_panel(key="upload")