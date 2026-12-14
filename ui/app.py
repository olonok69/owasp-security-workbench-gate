"""appsec-gate workbench: run the gate, read its reports, browse the control sets.

    uv run --extra ui streamlit run ui/app.py --server.address localhost

A view over the same CLI that CI runs: statuses come from the gate, never from the UI.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from appsec_gate import workbench
from appsec_gate.adapters import ADAPTERS

OUT = Path("runs/ui")
ICON = {"fail": "🔴", "not_evidenced": "🟠", "manual": "🔵", "pass": "🟢"}

st.set_page_config(page_title="appsec-gate workbench", layout="wide")
st.title("appsec-gate workbench")
page = st.sidebar.radio("View", ["Run the gate", "Reports", "Control sets"])


def show(report: dict, markdown: str) -> None:
    if not report:
        st.warning("No report was written (see the console output).")
        return
    s = workbench.summary(report)
    st.subheader(f"Overall: {report.get('overall', '?').upper()}")
    cols = st.columns(4)
    for col, status in zip(cols, ("fail", "not_evidenced", "manual", "pass"), strict=True):
        col.metric(f"{ICON[status]} {status}", s.get(status, 0))
    st.caption("`not_evidenced` and `manual` are not passes: no tool verified them.")
    rows = workbench.control_rows(report)
    st.dataframe([{**r, "status": f"{ICON.get(r['status'], '')} {r['status']}"} for r in rows],
                 hide_index=True, width="stretch")
    tools = report.get("tools", [])
    st.markdown("**Tools:** " + ", ".join(
        f"{t['name']} ({'ran' if t['ran'] else 'not run'}, {t.get('elapsed_s', 0)} s)" for t in tools))
    inv = next((t.get("inventory") for t in tools if t.get("inventory")), None)
    if inv:
        with st.expander(f"Attack surface (Noir): {inv.get('count', 0)} endpoints"):
            st.dataframe(inv.get("endpoints", []), hide_index=True, width="stretch")
    review = report.get("review")
    if review is not None:
        with st.expander("Reviewer (advisory): notes change no status"):
            if review.get("error"):
                st.info(f"Not run: {review['error']}")
            else:
                st.dataframe(review.get("notes", []), hide_index=True, width="stretch")
    with st.expander("Full report (Markdown)"):
        st.markdown(markdown)


if page == "Run the gate":
    left, right = st.columns([2, 1])
    target = left.text_input("Target directory", value=".")
    demo = right.checkbox("Demo (recorded output, no tools needed)", value=True)
    all_sets = workbench.set_ids()
    sets = st.multiselect("Control sets", all_sets,
                          default=[s for s in ("owasp_top10_2025", "owasp_llm_2025") if s in all_sets])
    tools = st.multiselect("Tools", [t for t in sorted(ADAPTERS) if t != "sarif"],
                           default=["opengrep", "noir", "gitleaks", "osv"],
                           help="zap needs tools.zap.url in the target's security-compliance.yaml")
    review = st.checkbox("Advisory LLM review (sends source to MODEL_PROVIDER)", value=False)
    if review:
        st.warning("The reviewer sends the target's tracked source code to the configured provider. "
                   "Get approval before reviewing a client's code.")
    if st.button("Run appsec-gate", type="primary"):
        with st.spinner("Running the gate..."):
            run = workbench.run_gate(target, demo=demo, sets=sets, tools=tools, review=review, out=OUT)
        st.session_state["last_run"] = run
    run = st.session_state.get("last_run")
    if run is not None:
        with st.expander("Console", expanded=not run.report):
            st.code(run.console)
        show(run.report, run.markdown)

elif page == "Reports":
    reports = workbench.list_reports(Path("runs"))
    if not reports:
        st.info("No reports under runs/ yet. Run the gate first.")
    else:
        chosen = st.selectbox("Report", reports, format_func=lambda p: str(p))
        show(*workbench.load(chosen))

else:
    set_id = st.selectbox("Control set", workbench.set_ids())
    st.dataframe(workbench.set_rows(set_id), hide_index=True, width="stretch",
                 column_config={"ref": st.column_config.LinkColumn("ref")})
