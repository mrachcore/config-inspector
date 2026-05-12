from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from utils.config_parser import (
    count_lines,
    detect_file_type,
    parse_env,
    parse_generic_key_value,
    parse_ini,
    parse_json,
    parse_yaml,
    preview_content,
)
from utils.report_generator import findings_to_csv, generate_text_report
from utils.security_checks import calculate_risk, run_security_checks


APP_TITLE = "Config Inspector"
APP_SUBTITLE = "by mrachcore"
APP_TAGLINE = "Local configuration analysis & validation dashboard"
BASE_DIR = Path(__file__).parent
LOGO_PATH = BASE_DIR / "assets" / "logo.png"
SAMPLE_DIR = BASE_DIR / "sample_configs"
SUPPORTED_TYPES = ["env", "ini", "conf", "json", "yaml", "txt"]
SEVERITY_COLORS = {
    "INFO": "#38bdf8",
    "WARNING": "#f59e0b",
    "HIGH": "#fb923c",
    "CRITICAL": "#ef4444",
}


st.set_page_config(
    page_title=APP_TITLE,
    page_icon="CI",
    layout="wide",
    initial_sidebar_state="expanded",
)


def apply_custom_css():
    """Add dark dashboard styling with simple Streamlit-compatible CSS."""
    st.markdown(
        """
        <style>
        :root {
            --bg: #07111f;
            --panel: #0e1b2d;
            --panel-soft: #132238;
            --border: rgba(148, 163, 184, 0.20);
            --text: #e5edf6;
            --muted: #9fb0c3;
            --cyan: #22d3ee;
            --blue: #60a5fa;
            --amber: #f59e0b;
            --red: #ef4444;
        }

        .stApp {
            background:
                radial-gradient(circle at 20% 10%, rgba(34, 211, 238, 0.10), transparent 26rem),
                linear-gradient(180deg, #07111f 0%, #0a1322 100%);
            color: var(--text);
        }

        section[data-testid="stSidebar"] {
            background: #08111f;
            border-right: 1px solid var(--border);
        }

        section[data-testid="stSidebar"] img {
            border-radius: 8px;
            border: 1px solid var(--border);
        }

        h1, h2, h3 {
            color: var(--text);
            letter-spacing: 0;
        }

        .ci-header {
            padding: 1.1rem 1.25rem;
            border: 1px solid var(--border);
            background: linear-gradient(135deg, rgba(14, 27, 45, 0.96), rgba(19, 34, 56, 0.86));
            border-radius: 8px;
            margin-bottom: 1rem;
        }

        .ci-header h1 {
            margin: 0;
            font-size: 2.2rem;
            line-height: 1.1;
        }

        .ci-subtitle {
            color: var(--cyan);
            font-size: 0.95rem;
            margin-top: 0.2rem;
            font-weight: 700;
        }

        .ci-tagline {
            color: var(--muted);
            margin-top: 0.7rem;
        }

        .ci-card, .metric-card, .finding-card {
            background: rgba(14, 27, 45, 0.94);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1rem;
            box-shadow: 0 12px 34px rgba(0, 0, 0, 0.18);
        }

        .ci-card h3 {
            font-size: 1.02rem;
            margin: 0 0 0.4rem 0;
        }

        .ci-card p, .metric-label, .small-muted {
            color: var(--muted);
        }

        .metric-card {
            min-height: 104px;
        }

        .metric-label {
            font-size: 0.82rem;
            text-transform: uppercase;
            letter-spacing: 0.04rem;
        }

        .metric-value {
            font-size: 1.9rem;
            font-weight: 800;
            color: var(--text);
            margin-top: 0.35rem;
        }

        .badge {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.25rem 0.55rem;
            border-radius: 999px;
            font-weight: 800;
            font-size: 0.75rem;
            border: 1px solid currentColor;
        }

        .terminal-box {
            background: #020617;
            color: #d1fae5;
            border: 1px solid rgba(34, 211, 238, 0.28);
            border-radius: 8px;
            padding: 1rem;
            overflow-x: auto;
            white-space: pre-wrap;
            font-family: Consolas, "Courier New", monospace;
            font-size: 0.88rem;
            line-height: 1.5;
        }

        div[data-testid="stDataFrame"], div[data-testid="stTable"] {
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
        }

        .stButton button, .stDownloadButton button {
            border-radius: 8px;
            border: 1px solid rgba(34, 211, 238, 0.35);
            background: #10233b;
            color: var(--text);
            font-weight: 700;
        }

        .stButton button:hover, .stDownloadButton button:hover {
            border-color: var(--cyan);
            color: var(--cyan);
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_session_state():
    """Prepare session values so every page can safely read them."""
    defaults = {
        "config_content": "",
        "metadata": {},
        "findings": [],
        "risk_summary": calculate_risk([]),
    }

    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def render_header(title=APP_TITLE, subtitle=APP_SUBTITLE, tagline=APP_TAGLINE):
    st.markdown(
        f"""
        <div class="ci-header">
            <h1>{title}</h1>
            <div class="ci-subtitle">{subtitle}</div>
            <div class="ci-tagline">{tagline}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(label, value, accent="#22d3ee"):
    st.markdown(
        f"""
        <div class="metric-card" style="border-top: 3px solid {accent};">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_status_badge(label, severity="INFO"):
    color = SEVERITY_COLORS.get(severity, "#38bdf8")
    st.markdown(
        f'<span class="badge" style="color:{color}; background:{color}18;">{label}</span>',
        unsafe_allow_html=True,
    )


def render_terminal_box(content):
    safe_content = (
        content.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    st.markdown(f'<div class="terminal-box">{safe_content}</div>', unsafe_allow_html=True)


def render_finding_card(finding):
    color = SEVERITY_COLORS.get(finding.get("severity"), "#38bdf8")
    st.markdown(
        f"""
        <div class="finding-card" style="border-left: 4px solid {color};">
            <span class="badge" style="color:{color}; background:{color}18;">{finding.get("severity")}</span>
            <h3>{finding.get("category")} | {finding.get("finding")}</h3>
            <p><strong>Line:</strong> {finding.get("line")} &nbsp; <strong>Matched:</strong> {finding.get("matched")}</p>
            <p>{finding.get("recommendation")}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def show_no_file_message():
    st.info("Upload a config file or load a sample config first.")


def load_config_into_state(filename, content, source="Uploaded file"):
    """Store uploaded or sample config content for all pages."""
    file_type = detect_file_type(filename)
    line_count = count_lines(content)
    size_bytes = len(content.encode("utf-8"))

    st.session_state.config_content = content
    st.session_state.metadata = {
        "filename": filename,
        "file_type": file_type,
        "line_count": line_count,
        "size_bytes": size_bytes,
        "source": source,
        "loaded_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    st.session_state.findings = []
    st.session_state.risk_summary = calculate_risk([])


def get_current_content():
    return st.session_state.get("config_content", "")


def get_current_metadata():
    return st.session_state.get("metadata", {})


def parse_current_config():
    content = get_current_content()
    file_type = get_current_metadata().get("file_type")

    if file_type == "json":
        return parse_json(content)
    if file_type == "yaml":
        return parse_yaml(content)
    if file_type == "ini":
        return parse_ini(content)
    if file_type == "env":
        return parse_env(content)
    if file_type in ["conf", "txt"]:
        return parse_generic_key_value(content)

    return {"success": False, "data": None, "error": "Unsupported file type."}


def dashboard_page():
    columns = st.columns([1, 3])
    with columns[0]:
        if LOGO_PATH.exists():
            st.image(str(LOGO_PATH), use_container_width=True)
    with columns[1]:
        render_header()
        st.write("A local dashboard for inspecting configuration files and detecting risky settings.")

    card_data = [
        ("Config Upload", "Upload local config files or load included fictional samples."),
        ("Structure Validation", "Validate JSON, YAML, INI, ENV, and simple key/value text."),
        ("Secret Detection", "Find likely hardcoded passwords, tokens, credentials, and weak values."),
        ("Risky Settings", "Check debug mode, development environments, public access, and disabled SSL/TLS."),
        ("Risk Overview", "Turn findings into a simple score junior admins can understand."),
        ("Report Export", "Download a clear text report and CSV findings table."),
    ]

    first_row = st.columns(3)
    second_row = st.columns(3)
    for index, (title, text) in enumerate(card_data):
        with (first_row + second_row)[index]:
            st.markdown(f'<div class="ci-card"><h3>{title}</h3><p>{text}</p></div>', unsafe_allow_html=True)

    st.subheader("How to use")
    steps = pd.DataFrame(
        [
            {"Step": 1, "Action": "Upload a config file"},
            {"Step": 2, "Action": "Review detected structure"},
            {"Step": 3, "Action": "Run security checks"},
            {"Step": 4, "Action": "Export report"},
        ]
    )
    st.table(steps)


def upload_page():
    render_header("Upload Config", APP_SUBTITLE, "Load a file and preview it before analysis.")

    uploaded_file = st.file_uploader(
        "Choose a config file",
        type=["env", "ini", "cfg", "conf", "json", "yaml", "yml", "txt"],
    )

    if uploaded_file:
        try:
            raw_bytes = uploaded_file.getvalue()

            if len(raw_bytes) > 2_000_000:
                st.warning("This file is larger than 2 MB. The preview and checks may be slower.")

            content = raw_bytes.decode("utf-8")
            file_type = detect_file_type(uploaded_file.name)

            if file_type == "unsupported":
                st.error("Unsupported file type. Please upload ENV, INI, CFG, CONF, JSON, YAML, YML, or TXT.")
            else:
                load_config_into_state(uploaded_file.name, content, "Uploaded file")
                st.success("Config file loaded successfully.")
        except UnicodeDecodeError:
            st.error("This file could not be decoded as UTF-8 text. Please upload a plain text config file.")
        except Exception as error:
            st.error(f"Something went wrong while reading the file: {error}")

    st.divider()
    st.subheader("Load sample config")
    sample_files = sorted(SAMPLE_DIR.glob("*")) if SAMPLE_DIR.exists() else []
    sample_names = ["Choose a sample"] + [sample.name for sample in sample_files]
    selected_sample = st.selectbox("Included fictional unsafe examples", sample_names)

    if st.button("Load selected sample") and selected_sample != "Choose a sample":
        sample_path = SAMPLE_DIR / selected_sample
        try:
            load_config_into_state(selected_sample, sample_path.read_text(encoding="utf-8"), "Sample config")
            st.success(f"Loaded {selected_sample}.")
        except Exception as error:
            st.error(f"Could not load sample config: {error}")

    metadata = get_current_metadata()
    content = get_current_content()

    if metadata:
        st.divider()
        st.subheader("File details")
        cols = st.columns(4)
        with cols[0]:
            render_metric_card("File type", metadata.get("file_type", "-").upper(), "#22d3ee")
        with cols[1]:
            render_metric_card("Size", f"{metadata.get('size_bytes', 0)} B", "#60a5fa")
        with cols[2]:
            render_metric_card("Lines", metadata.get("line_count", 0), "#f59e0b")
        with cols[3]:
            render_metric_card("Source", metadata.get("source", "-"), "#fb923c")

        if not content.strip():
            st.warning("The selected file is empty.")

        st.subheader("Raw preview")
        render_terminal_box(preview_content(content))


def structure_viewer_page():
    render_header("Structure Viewer", APP_SUBTITLE, "Validate and inspect the detected config structure.")

    if not get_current_content():
        show_no_file_message()
        return

    metadata = get_current_metadata()
    st.caption(f"Current file: {metadata.get('filename')} | Type: {metadata.get('file_type')}")
    result = parse_current_config()

    if not result.get("success"):
        st.error(result.get("error", "Could not parse this config."))
        st.subheader("Raw preview")
        render_terminal_box(preview_content(get_current_content()))
        return

    file_type = metadata.get("file_type")

    if file_type in ["json", "yaml", "ini"]:
        st.success(f"{file_type.upper()} structure is valid.")
        st.json(result.get("data"))
    elif file_type == "env":
        rows = result.get("data", [])
        invalid_lines = result.get("invalid_lines", [])
        st.success("ENV structure parsed.")
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
        if invalid_lines:
            st.warning("Some non-empty lines could not be parsed as KEY=VALUE.")
            st.dataframe(pd.DataFrame(invalid_lines), use_container_width=True)
    else:
        rows = result.get("data", [])
        invalid_lines = result.get("invalid_lines", [])
        st.info("Generic text preview with basic key/value detection.")
        if rows:
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
        else:
            st.write("No clear key/value pairs were detected.")
        with st.expander("Raw file preview", expanded=True):
            render_terminal_box(preview_content(get_current_content()))
        if invalid_lines:
            st.caption(f"{len(invalid_lines)} lines were ignored because they did not look like key/value settings.")


def security_checks_page():
    render_header("Security Checks", APP_SUBTITLE, "Run local checks for risky settings and possible secrets.")

    if not get_current_content():
        show_no_file_message()
        return

    if st.button("Run security checks", type="primary"):
        findings = run_security_checks(get_current_content(), get_current_metadata().get("file_type"))
        st.session_state.findings = findings
        st.session_state.risk_summary = calculate_risk(findings)
        st.success(f"Checks completed. {len(findings)} finding(s) detected.")

    findings = st.session_state.get("findings", [])

    if not findings:
        st.info("No findings are currently available. Run the checks to analyze the loaded config.")
        return

    for finding in findings:
        render_finding_card(finding)
        st.write("")


def risk_overview_page():
    render_header("Risk Overview", APP_SUBTITLE, "Simple scoring for fast sysadmin triage.")

    findings = st.session_state.get("findings", [])
    risk_summary = calculate_risk(findings)
    st.session_state.risk_summary = risk_summary

    if not get_current_content():
        show_no_file_message()
        return

    if not findings:
        st.info("Run Security Checks first to build the risk overview.")
        return

    cols = st.columns(6)
    metrics = [
        ("Total", risk_summary["total_findings"], "#22d3ee"),
        ("Critical", risk_summary["critical"], "#ef4444"),
        ("High", risk_summary["high"], "#fb923c"),
        ("Warning", risk_summary["warning"], "#f59e0b"),
        ("Score", risk_summary["score"], "#60a5fa"),
        ("Risk", risk_summary["risk"], "#22d3ee"),
    ]

    for column, (label, value, color) in zip(cols, metrics):
        with column:
            render_metric_card(label, value, color)

    st.subheader("Findings by severity")
    severity_data = pd.DataFrame(
        {
            "Severity": ["INFO", "WARNING", "HIGH", "CRITICAL"],
            "Count": [
                risk_summary["info"],
                risk_summary["warning"],
                risk_summary["high"],
                risk_summary["critical"],
            ],
        }
    ).set_index("Severity")
    st.bar_chart(severity_data)

    st.subheader("Sorted findings")
    st.dataframe(pd.DataFrame(findings), use_container_width=True)


def reports_page():
    render_header("Reports", APP_SUBTITLE, "Export a clean local report for documentation.")

    if not get_current_content():
        show_no_file_message()
        return

    findings = st.session_state.get("findings", [])
    risk_summary = calculate_risk(findings)
    metadata = get_current_metadata()

    if not findings:
        st.warning("No findings yet. Run Security Checks first for a useful report.")

    report_text = generate_text_report(metadata, findings, risk_summary)
    st.subheader("Report preview")
    render_terminal_box(report_text)

    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            "Download TXT report",
            data=report_text,
            file_name="config_inspector_report.txt",
            mime="text/plain",
        )
    with col2:
        st.download_button(
            "Download findings CSV",
            data=findings_to_csv(findings),
            file_name="config_inspector_findings.csv",
            mime="text/csv",
        )


def about_page():
    render_header("About Config Inspector", APP_SUBTITLE, "A beginner-friendly local sysadmin portfolio project.")

    st.write(
        "Config Inspector is a local configuration analysis and validation dashboard created as part of my "
        "learning path during my Ausbildung as Fachinformatiker für Systemintegration."
    )

    st.subheader("Purpose")
    purpose_cols = st.columns(5)
    purpose_items = [
        "Inspect config files",
        "Detect risky settings",
        "Identify possible secrets",
        "Validate config structure",
        "Generate reports",
    ]
    for column, item in zip(purpose_cols, purpose_items):
        with column:
            st.markdown(f'<div class="ci-card"><h3>{item}</h3></div>', unsafe_allow_html=True)

    st.subheader("Skills")
    skills = [
        "Python",
        "Streamlit",
        "Config Parsing",
        "Security Checks",
        "Regex",
        "JSON",
        "YAML",
        "INI",
        "Reporting",
        "Sysadmin Tools",
    ]
    st.markdown(" ".join([f'<span class="badge" style="color:#22d3ee;">{skill}</span>' for skill in skills]), unsafe_allow_html=True)

    st.subheader("GitHub")
    st.write("https://github.com/mrachcore/config-inspector")

    st.subheader("Disclaimer")
    st.info("This tool does not upload files anywhere. All checks are performed locally.")


def render_sidebar():
    if LOGO_PATH.exists():
        st.sidebar.image(str(LOGO_PATH), use_container_width=True)

    st.sidebar.markdown(f"### {APP_TITLE}")
    st.sidebar.caption(APP_SUBTITLE)

    pages = [
        "Dashboard",
        "Upload Config",
        "Structure Viewer",
        "Security Checks",
        "Risk Overview",
        "Reports",
        "About",
    ]
    selected_page = st.sidebar.radio("Navigation", pages)

    metadata = get_current_metadata()
    if metadata:
        st.sidebar.divider()
        st.sidebar.caption("Loaded config")
        st.sidebar.write(metadata.get("filename"))
        st.sidebar.write(f"Type: {metadata.get('file_type', '-').upper()}")
        st.sidebar.write(f"Lines: {metadata.get('line_count', 0)}")

    return selected_page


def main():
    apply_custom_css()
    init_session_state()
    selected_page = render_sidebar()

    if selected_page == "Dashboard":
        dashboard_page()
    elif selected_page == "Upload Config":
        upload_page()
    elif selected_page == "Structure Viewer":
        structure_viewer_page()
    elif selected_page == "Security Checks":
        security_checks_page()
    elif selected_page == "Risk Overview":
        risk_overview_page()
    elif selected_page == "Reports":
        reports_page()
    elif selected_page == "About":
        about_page()


if __name__ == "__main__":
    main()
