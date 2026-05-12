import io
from datetime import datetime

import pandas as pd


def generate_text_report(metadata, findings, risk_summary):
    """Create a plain text report that can be downloaded from Streamlit."""
    lines = [
        "Config Inspector Report",
        "by mrachcore",
        "=" * 60,
        f"Audit date/time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"File name: {metadata.get('filename', 'Unknown')}",
        f"Detected file type: {metadata.get('file_type', 'Unknown')}",
        f"Total lines: {metadata.get('line_count', 0)}",
        "",
        "Risk Summary",
        "-" * 60,
        f"Total findings: {risk_summary.get('total_findings', 0)}",
        f"Critical findings: {risk_summary.get('critical', 0)}",
        f"High findings: {risk_summary.get('high', 0)}",
        f"Warning findings: {risk_summary.get('warning', 0)}",
        f"Info findings: {risk_summary.get('info', 0)}",
        f"Overall score: {risk_summary.get('score', 0)}",
        f"Overall risk: {risk_summary.get('risk', 'Low')}",
        "",
        "Detailed Findings",
        "-" * 60,
    ]

    if not findings:
        lines.append("No findings were detected.")
    else:
        for index, finding in enumerate(findings, start=1):
            lines.extend(
                [
                    f"{index}. {finding.get('severity')} - {finding.get('category')}",
                    f"   Finding: {finding.get('finding')}",
                    f"   Line: {finding.get('line')}",
                    f"   Matched: {finding.get('matched')}",
                    f"   Recommendation: {finding.get('recommendation')}",
                    "",
                ]
            )

    lines.extend(
        [
            "",
            "General Recommendations",
            "-" * 60,
            "- Keep production configuration separate from development configuration.",
            "- Do not store real passwords, tokens, or private keys in config files.",
            "- Review public access, debug mode, and transport security settings before deployment.",
            "- Validate JSON, YAML, and INI syntax before sharing configuration files.",
            "",
            "Disclaimer",
            "-" * 60,
            "This report is a learning-focused local analysis and does not replace a full security audit.",
        ]
    )

    return "\n".join(lines)


def findings_to_csv(findings):
    """Convert findings to CSV text for download."""
    dataframe = pd.DataFrame(findings)
    csv_buffer = io.StringIO()
    dataframe.to_csv(csv_buffer, index=False)
    return csv_buffer.getvalue()
