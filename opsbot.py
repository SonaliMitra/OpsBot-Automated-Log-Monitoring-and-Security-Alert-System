import re
from datetime import datetime, timedelta
from collections import Counter

import pandas as pd
import plotly.express as px
import streamlit as st

# OpsBot AI - Security Log Intelligence Platform
# Single-file application containing all required project logic.

PAGE_TITLE = "OpsBot AI - Security Log Intelligence Platform"
PAGE_ICON = "🔒"

SEVERITY_RULES = {
    "CRITICAL": ["CRITICAL", "PANIC", "FATAL", "KERNEL PANIC", "SYSTEM FAILURE"],
    "ERROR": ["ERROR", "EXCEPTION", "TRACEBACK", "FAILURE", "UNABLE TO"],
    "WARNING": ["WARNING", "WARN", "RESOURCE WARNING"],
    "FAILED LOGIN": ["FAILED LOGIN", "INVALID PASSWORD", "AUTH FAILURE", "LOGIN FAILED"],
    "ACCESS DENIED": ["ACCESS DENIED", "PERMISSION DENIED", "DENIED"],
    "UNAUTHORIZED": ["UNAUTHORIZED", "401", "UNAUTH"],
    "TIMEOUT": ["TIMEOUT", "TIMED OUT"],
}

IGNORE_PATTERNS = ["DEBUG", "TRACE", "INFO"]

TIMESTAMP_PATTERNS = [
    r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})",
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})",
    r"(?P<ts>[A-Za-z]{3} \d{1,2} \d{2}:\d{2}:\d{2})",
    r"\[(?P<ts>[^\]]+)\]",
]

IP_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")


def set_layout():
    st.set_page_config(page_title=PAGE_TITLE, page_icon=PAGE_ICON, layout="wide")


def inject_styles():
    css = """
    <style>
    .stApp { background: #07101e; color: #eef2ff; }
    .header-box { padding: 18px 20px; border-radius: 16px; background: rgba(14, 27, 54, 0.92); margin-bottom: 16px; }
    .header-title { font-size: 32px; font-weight: 700; color: #d1e8ff; margin: 0; }
    .header-subtitle { color: #9bb4d9; margin-top: 6px; }
    .metric-card { background: rgba(12, 23, 48, 0.92); border: 1px solid rgba(255,255,255,0.08); border-radius: 14px; padding: 16px; }
    .metric-label { color: #9bb4d9; font-size: 0.9rem; margin-bottom: 6px; }
    .metric-value { color: #ffffff; font-size: 1.8rem; font-weight: 700; }
    .alert-card { border-radius: 14px; padding: 14px; margin-bottom: 12px; }
    .alert-critical { background: rgba(255, 70, 70, 0.14); border: 1px solid rgba(255, 70, 70, 0.24); }
    .alert-high { background: rgba(255, 151, 0, 0.12); border: 1px solid rgba(255, 151, 0, 0.22); }
    .alert-info { background: rgba(34, 168, 230, 0.12); border: 1px solid rgba(34, 168, 230, 0.24); }
    .insight-item { background: rgba(255,255,255,0.04); border-radius: 12px; padding: 12px; margin-bottom: 10px; }
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)


def parse_timestamp(text: str):
    for pattern in TIMESTAMP_PATTERNS:
        match = re.search(pattern, text)
        if match:
            value = match.group("ts")
            for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S", "%Y-%m-%d %H:%M:%S %z"]:
                try:
                    parsed = datetime.strptime(value, fmt)
                    if fmt == "%b %d %H:%M:%S":
                        return parsed.replace(year=datetime.now().year)
                    return parsed
                except ValueError:
                    continue
    return None


def classify_severity(line: str):
    normalized = line.upper()
    if any(ignore in normalized for ignore in IGNORE_PATTERNS) and not any(keyword in normalized for keyword in ["FAILED", "DENIED", "ERROR", "CRITICAL", "UNAUTHORIZED"]):
        return None
    for severity, keywords in SEVERITY_RULES.items():
        for keyword in keywords:
            if keyword in normalized:
                return severity
    if "FAILED LOGIN" in normalized or "LOGIN FAILED" in normalized or "INVALID PASSWORD" in normalized:
        return "FAILED LOGIN"
    if "ACCESS DENIED" in normalized or "PERMISSION DENIED" in normalized:
        return "ACCESS DENIED"
    if "UNAUTHORIZED" in normalized or " 401 " in normalized:
        return "UNAUTHORIZED"
    if "TIMEOUT" in normalized or "TIMED OUT" in normalized:
        return "TIMEOUT"
    return "UNKNOWN"


def parse_logs(text: str):
    rows = []
    for index, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        severity = classify_severity(raw_line)
        if severity is None:
            continue
        timestamp = parse_timestamp(raw_line)
        if timestamp is None:
            timestamp = datetime.now()
        ip_match = IP_PATTERN.search(raw_line)
        rows.append({
            "row": index,
            "timestamp": timestamp,
            "severity": severity,
            "message": raw_line.strip(),
            "ip": ip_match.group(0) if ip_match else "-",
            "raw": raw_line,
        })
    return pd.DataFrame(rows)


def score_security(events: pd.DataFrame):
    counts = events["severity"].value_counts().to_dict() if not events.empty else {}
    score = 100
    score -= counts.get("CRITICAL", 0) * 18
    score -= counts.get("ERROR", 0) * 8
    score -= counts.get("FAILED LOGIN", 0) * 5
    score -= counts.get("ACCESS DENIED", 0) * 6
    score -= counts.get("UNAUTHORIZED", 0) * 6
    score -= counts.get("TIMEOUT", 0) * 2
    score -= counts.get("UNKNOWN", 0) * 1
    repeated_ips = events["ip"].value_counts()
    score -= sum(max(0, count - 3) * 2 for count in repeated_ips if count >= 4)
    return max(0, min(100, score))


def threat_level(score: int):
    if score >= 90:
        return "LOW"
    if score >= 70:
        return "MEDIUM"
    if score >= 50:
        return "HIGH"
    return "CRITICAL"


def severity_to_threat(severity: str):
    if severity == "CRITICAL":
        return "CRITICAL"
    if severity in {"ERROR", "ACCESS DENIED", "UNAUTHORIZED"}:
        return "HIGH"
    if severity == "FAILED LOGIN":
        return "MEDIUM"
    if severity == "WARNING":
        return "LOW"
    return "LOW"


def build_report(metrics: dict, summary: list, events: pd.DataFrame):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"OpsBot AI Security Report",
        f"Generated: {timestamp}",
        "",
        f"Threat Level: {metrics['threat_level']}",
        f"Security Score: {metrics['security_score']}/100",
        f"Total Events: {metrics['total_events']}",
        f"Unique IPs: {metrics['unique_ips']}",
        "",
        "Alert Summary:",
    ]
    lines.extend(f"- {item}" for item in summary)
    lines.append("")
    lines.append("Event Counts:")
    for label in ["CRITICAL", "ERROR", "WARNING", "FAILED LOGIN", "ACCESS DENIED", "UNAUTHORIZED", "TIMEOUT", "UNKNOWN"]:
        lines.append(f"- {label}: {metrics['counts'].get(label, 0)}")
    lines.append("")
    lines.append("Top 10 Recent Events:")
    for _, row in events.sort_values("timestamp", ascending=False).head(10).iterrows():
        lines.append(f"[{row['timestamp']}] {row['severity']} {row['ip']} {row['message']}")
    return "opsbot_security_report.txt", "\n".join(lines)


def sample_log_text():
    return """
2026-06-19T08:12:16 server1 ERROR Failed to connect to database from 10.0.0.5
2026-06-19T08:12:20 server1 WARNING High memory utilization detected
2026-06-19T08:12:31 server1 FAILED LOGIN invalid password for user admin from 192.168.1.45
2026-06-19T08:12:42 server1 ACCESS DENIED permission denied for /etc/shadow from 10.0.0.5
2026-06-19T08:13:10 server1 CRITICAL Kernel panic - out of memory
2026-06-19T08:13:32 server1 UNAUTHORIZED 401 access attempt from 203.0.113.12
2026-06-19T08:14:01 server1 TIMEOUT Connection timed out to backend service
2026-06-19T08:15:05 server1 ERROR Application exception occurred in auth service
"""


def render_metric_card(label: str, value, caption: str = ""):
    st.markdown(
        f"<div class='metric-card'><div class='metric-label'>{label}</div><div class='metric-value'>{value}</div>"
        + (f"<div class='metric-label'>{caption}</div>" if caption else "")
        + "</div>",
        unsafe_allow_html=True,
    )


def render_alerts(metrics: dict):
    alerts = []
    if metrics["counts"].get("CRITICAL", 0) > 0:
        alerts.append(("CRITICAL", f"{metrics['counts'].get('CRITICAL')} critical events require immediate review."))
    if metrics["counts"].get("FAILED LOGIN", 0) >= 5:
        alerts.append(("HIGH", f"{metrics['counts'].get('FAILED LOGIN')} failed login attempts detected."))
    if metrics["threat_level"] in {"HIGH", "CRITICAL"}:
        alerts.append(("HIGH", f"Security score is {metrics['security_score']}. Elevated risk observed."))
    if not alerts:
        alerts.append(("INFO", "No active high-priority alerts. Continue monitoring."))
    for severity, message in alerts:
        css_class = "alert-critical" if severity == "CRITICAL" else "alert-high" if severity == "HIGH" else "alert-info"
        st.markdown(f"<div class='alert-card {css_class}'><strong>{severity}</strong> {message}</div>", unsafe_allow_html=True)


def render_dashboard(events: pd.DataFrame, metrics: dict, notes: list):
    st.markdown(f"<div class='header-box'><div class='header-title'>{PAGE_TITLE}</div><div class='header-subtitle'>A lightweight security log intelligence workspace for threat scoring, incident insights, and event exploration.</div></div>", unsafe_allow_html=True)
    col1, col2, col3, col4 = st.columns(4)
    render_metric_card("Security Score", metrics["security_score"], "Higher = safer") if col1 else None
    with col1:
        render_metric_card("Threat Level", metrics["threat_level"], "Risk posture")
    with col2:
        render_metric_card("Total Events", metrics["total_events"], "Parsed entries")
    with col3:
        render_metric_card("Unique IPs", metrics["unique_ips"], "Distinct senders")
    with col4:
        render_metric_card("Critical Events", metrics["counts"].get("CRITICAL", 0), "Immediate attention")

    st.markdown("---")
    left, right = st.columns([3, 1])
    with left:
        if events.empty:
            st.warning("No security events available. Upload a log file or enable sample data.")
            return
        st.subheader("Security Visualizations")
        distribution = pd.Series(metrics["counts"]).reset_index()
        distribution.columns = ["severity", "count"]
        distribution = distribution[distribution["count"] > 0]
        if not distribution.empty:
            fig = px.pie(distribution, names="severity", values="count", title="Event Severity Distribution", hole=0.35)
            st.plotly_chart(fig, use_container_width=True)

        trend = events.set_index("timestamp").resample("5min").size().reset_index(name="count")
        if not trend.empty:
            fig2 = px.line(trend, x="timestamp", y="count", title="Event Trend (5-minute buckets)")
            st.plotly_chart(fig2, use_container_width=True)

        if not events.empty:
            recent = events.sort_values("timestamp", ascending=False).head(10)
            st.markdown("#### Recent Security Events")
            st.dataframe(recent[["timestamp", "severity", "ip", "message"]].reset_index(drop=True), use_container_width=True)

    with right:
        st.subheader("Operations Insights")
        for item in notes:
            st.markdown(f"<div class='insight-item'>{item}</div>", unsafe_allow_html=True)
        st.markdown("---")
        st.subheader("Alert Center")
        render_alerts(metrics)

    st.markdown("---")
    st.subheader("Security Event Table")
    st.dataframe(events.sort_values("timestamp", ascending=False).reset_index(drop=True), use_container_width=True)


def create_metrics(events: pd.DataFrame):
    counts = events["severity"].value_counts().to_dict()
    score = score_security(events)
    return {
        "counts": counts,
        "total_events": len(events),
        "unique_ips": events["ip"].nunique() if not events.empty else 0,
        "security_score": score,
        "threat_level": threat_level(score),
    }


def build_insights(metrics: dict):
    insights = []
    if metrics["counts"].get("CRITICAL", 0) > 0:
        insights.append("Critical incident indicators exist. Engage incident response and investigate immediately.")
    if metrics["counts"].get("FAILED LOGIN", 0) >= 5:
        insights.append("Multiple failed login attempts suggest credential stuffing or brute-force activity.")
    if metrics["counts"].get("UNAUTHORIZED", 0) > 0 or metrics["counts"].get("ACCESS DENIED", 0) > 0:
        insights.append("Unauthorized or denied access events are present. Review access control and authentication logs.")
    if metrics["security_score"] < 60:
        insights.append("Security posture is weakened. Prioritize threat containment and log triage.")
    if not insights:
        insights.append("Log intake is healthy and no immediate high-priority alert patterns were detected.")
    return insights


def main():
    set_layout()
    inject_styles()

    st.sidebar.title("OpsBot AI Controls")
    uploaded_file = st.sidebar.file_uploader("Upload log file", type=["txt", "log"])
    sample_checkbox = st.sidebar.checkbox("Use demo sample data")
    severity_filter = st.sidebar.multiselect("Filter by severity", options=list(SEVERITY_RULES.keys()) + ["UNKNOWN"], default=None)
    threat_filter = st.sidebar.multiselect("Filter by threat level", options=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    keyword = st.sidebar.text_input("Search keywords")
    ip_search = st.sidebar.text_input("IP contains")
    download_report = st.sidebar.button("Generate security report")

    raw_text = ""
    if uploaded_file is not None:
        raw_text = uploaded_file.getvalue().decode("utf-8", errors="replace")
    elif sample_checkbox:
        raw_text = sample_log_text()

    if not raw_text:
        st.markdown("## Welcome to OpsBot AI")
        st.markdown("Upload a log file or enable sample data to analyze security events, detect threat patterns, and generate incident-ready insights.")
        st.info("Supported logs include most server, firewall, IDS, and application text logs.")
        return

    events = parse_logs(raw_text)
    metrics = create_metrics(events)
    insights = build_insights(metrics)

    if severity_filter:
        events = events[events["severity"].isin(severity_filter)]
    if threat_filter:
        events = events[events["severity"].apply(severity_to_threat).isin(threat_filter)]
    if keyword:
        events = events[events["message"].str.contains(keyword, case=False, na=False) | events["raw"].str.contains(keyword, case=False, na=False)]
    if ip_search:
        events = events[events["ip"].str.contains(ip_search, na=False)]

    filtered_metrics = create_metrics(events)
    filtered_insights = build_insights(filtered_metrics)

    render_dashboard(events, filtered_metrics, filtered_insights)

    if download_report:
        filename, report = build_report(filtered_metrics, filtered_insights, events)
        st.download_button("Download report as TXT", report, file_name=filename, mime="text/plain")


if __name__ == "__main__":
    main()
