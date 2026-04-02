"""
app.py — CloudSentry Streamlit UI
Multi-page security posture management dashboard.
Pages: Dashboard | Compliance | Reports | History | Demo Mode
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

# NFR-010: Install credential log scrubber at startup
# Ensures no AWS credentials can ever appear in log output
from scanner.utils import install_log_scrubber
install_log_scrubber()

# ─── Page Config ─────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="CloudSentry — AWS Security Posture Management",
    page_icon="☁️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ───────────────────────────────────────────────────────────────

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

    html, body, [class*="css"]  { font-family: 'Inter', sans-serif; }

    /* Sidebar branding */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0F172A 0%, #1E293B 100%);
    }
    section[data-testid="stSidebar"] * { color: #E2E8F0 !important; }

    /* Metric cards */
    div[data-testid="metric-container"] {
        background: linear-gradient(135deg, #1E293B, #0F172A);
        border: 1px solid #334155;
        border-radius: 12px;
        padding: 16px;
        box-shadow: 0 4px 24px rgba(0,0,0,0.3);
    }

    /* Severity badges */
    .badge-CRITICAL { background:#FF4444;color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600; }
    .badge-HIGH     { background:#FF8C00;color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600; }
    .badge-MEDIUM   { background:#F59E0B;color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600; }
    .badge-LOW      { background:#22C55E;color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600; }
    .badge-INFO     { background:#64748B;color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600; }

    /* Score ring colors */
    .score-great  { color: #22C55E; font-size: 3rem; font-weight: 700; }
    .score-warn   { color: #F59E0B; font-size: 3rem; font-weight: 700; }
    .score-bad    { color: #EF4444; font-size: 3rem; font-weight: 700; }

    /* Main area background */
    .stApp { background: #0A0F1E; }
    
    /* Button style */
    .stButton > button {
        background: linear-gradient(135deg, #3B82F6, #1D4ED8);
        color: white;
        border: none;
        border-radius: 8px;
        font-weight: 600;
        padding: 0.5rem 1.5rem;
    }
    .stButton > button:hover {
        background: linear-gradient(135deg, #2563EB, #1E40AF);
        transform: translateY(-1px);
        box-shadow: 0 4px 12px rgba(59,130,246,0.4);
    }
</style>
""", unsafe_allow_html=True)

# NFR-011: Content Security Policy via meta tag
# Streamlit does not support custom HTTP headers directly; CSP is enforced
# via HTML meta tag to prevent XSS attacks on rendered content.
st.markdown(
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'self\' \'unsafe-inline\' https://fonts.googleapis.com '
    'https://fonts.gstatic.com data:; '
    'script-src \'self\' \'unsafe-inline\' \'unsafe-eval\'; '
    'img-src \'self\' data: blob:; '
    'connect-src \'self\' wss: ws:;">',
    unsafe_allow_html=True,
)

# ─── Constants ────────────────────────────────────────────────────────────────

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_COLORS = {
    "CRITICAL": "#FF4444",
    "HIGH":     "#FF8C00",
    "MEDIUM":   "#F59E0B",
    "LOW":      "#22C55E",
    "INFO":     "#64748B",
}
ALL_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "ca-central-1", "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-central-1", "eu-north-1", "ap-southeast-1", "ap-southeast-2",
    "ap-northeast-1", "ap-northeast-2", "ap-south-1",
    "sa-east-1", "me-south-1", "af-south-1",
]
DATA_DIR = Path(__file__).parent / "data"
HISTORY_PATH = DATA_DIR / "scan_history.json"
DEMO_PATH = DATA_DIR / "demo_findings.json"


# ─── Data Helpers ─────────────────────────────────────────────────────────────

def _load_finding_cls():
    from scanner.engine import Finding
    return Finding


def _load_scan_history() -> list[dict]:
    """Load scan history — SQLite first (SE-054), JSON fallback."""
    try:
        from database import load_history
        rows = load_history(limit=50)
        if rows:
            return rows
    except Exception:
        pass
    # JSON fallback
    try:
        if HISTORY_PATH.exists():
            return json.loads(HISTORY_PATH.read_text())
    except Exception:
        pass
    return []


def _load_demo_findings():
    """Load demo findings from JSON and convert to Finding dataclass instances."""
    from scanner.engine import Finding
    raw = json.loads(DEMO_PATH.read_text())
    findings = []
    for d in raw:
        findings.append(Finding(
            rule_id=d["rule_id"],
            title=d["title"],
            description=d["description"],
            severity=d["severity"],
            severity_score=d["severity_score"],
            service=d["service"],
            resource_id=d["resource_id"],
            resource_arn=d["resource_arn"],
            region=d["region"],
            cis_control_ids=d["cis_control_ids"],
            nist_control_ids=d["nist_control_ids"],
            remediation_steps=d["remediation_steps"],
            remediation_terraform=d["remediation_terraform"],
            remediation_cli=d["remediation_cli"],
            status=d.get("status", "open"),
        ))
    return findings


def _findings_to_df(findings) -> pd.DataFrame:
    rows = []
    for f in findings:
        rows.append({
            "Severity":    f.severity,
            "Score":       f.severity_score,
            "Service":     f.service,
            "Rule ID":     f.rule_id,
            "Resource ID": f.resource_id,
            "Title":       f.title,
            "CIS Controls": ", ".join(f.cis_control_ids) or "—",
            "NIST Controls": ", ".join(f.nist_control_ids) or "—",
            "Status":      f.status,
            "Region":      f.region,
        })
    return pd.DataFrame(rows)


def _color_severity(val):
    colors = {
        "CRITICAL": "background-color:#4a1010;color:#FF6B6B;font-weight:600",
        "HIGH":     "background-color:#4a2800;color:#FFB347;font-weight:600",
        "MEDIUM":   "background-color:#3a3000;color:#FFD700;font-weight:600",
        "LOW":      "background-color:#0d2e1a;color:#6BCB77;font-weight:600",
        "INFO":     "background-color:#1e2535;color:#94A3B8;font-weight:600",
    }
    return colors.get(val, "")


def _posture_color_class(score: float) -> str:
    if score >= 75:
        return "score-great"
    elif score >= 50:
        return "score-warn"
    return "score-bad"


# ─── Sidebar Navigation ───────────────────────────────────────────────────────

def _sidebar():
    with st.sidebar:
        st.markdown("""
        <div style="text-align:center;padding:16px 0 8px;">
            <div style="font-size:2rem;">☁️</div>
            <div style="font-size:1.3rem;font-weight:700;color:#60A5FA;">CloudSentry</div>
            <div style="font-size:0.75rem;color:#64748B;margin-top:2px;">AWS Security Posture Manager</div>
        </div>
        <hr style="border-color:#334155;margin:8px 0 16px;">
        """, unsafe_allow_html=True)

        page = st.radio(
            "Navigate",
            ["🏠 Dashboard", "✅ Compliance", "📄 Reports", "📊 History", "🎮 Demo Mode"],
            label_visibility="collapsed",
        )

        st.markdown("<hr style='border-color:#334155;margin:16px 0 8px;'>", unsafe_allow_html=True)
        st.markdown(
            "<div style='font-size:0.7rem;color:#475569;text-align:center;'>"
            "CIS AWS v2.0 · NIST 800-53 Rev5<br>"
            "25 Security Rules · 5 Services"
            "</div>",
            unsafe_allow_html=True,
        )

    return page


# ─── Dashboard Page ───────────────────────────────────────────────────────────

def _page_dashboard():
    st.title("☁️ CloudSentry — Security Posture Dashboard")

    # ── Credential Inputs (CC-001, CC-002) ───────────────────────────────
    with st.sidebar:
        st.markdown("### 🔑 AWS Credentials")

        auth_mode = st.radio(
            "Authentication Method",
            ["🔑 Static Keys", "🎭 Assume IAM Role"],
            key="auth_mode",
            horizontal=True,
        )

        access_key = st.text_input("AWS Access Key ID", type="password", key="ak")
        secret_key = st.text_input("AWS Secret Access Key", type="password", key="sk")

        # CC-002: IAM Role Assumption
        role_arn = ""
        if auth_mode == "🎭 Assume IAM Role":
            role_arn = st.text_input(
                "IAM Role ARN to assume",
                placeholder="arn:aws:iam::123456789012:role/SecurityAuditRole",
                key="role_arn",
            )
            st.caption("Access Key above is used to call sts:AssumeRole, then discarded.")

        regions = st.multiselect(
            "Regions to scan",
            ALL_REGIONS,
            default=["us-east-1"],
            key="regions",
        )

        scan_btn = st.button("🔍 Connect & Scan", use_container_width=True)

        # CC-007: Explicit credential clearing / disconnect
        if st.session_state.get("scan_result"):
            if st.button("🔌 Disconnect & Clear Session", use_container_width=True, type="secondary"):
                for key in list(st.session_state.keys()):
                    del st.session_state[key]
                st.success("Session cleared. All credentials removed from memory.")
                st.rerun()

        st.markdown("---")
        st.caption("No credentials? Try **Demo Mode** →")

    # ── Run Scan (SE-053: real-time progress via st.status) ─────────────────
    if scan_btn:
        from scanner.utils import validate_access_key, validate_role_arn, validate_regions

        # NFR-013: Validate all inputs before any AWS call
        errors = []
        key_err = validate_access_key(access_key)
        if key_err:
            errors.append(key_err)
        if not access_key or not secret_key:
            errors.append("Both AWS Access Key ID and Secret Access Key are required.")
        arn_err = validate_role_arn(role_arn)
        if arn_err:
            errors.append(arn_err)
        region_err = validate_regions(regions)
        if region_err:
            errors.append(region_err)

        if errors:
            for e in errors:
                st.error(e)
            return

        # CC-003: Validate credentials before scan
        with st.spinner("Validating credentials…"):
            try:
                import boto3
                sts = boto3.client(
                    "sts",
                    aws_access_key_id=access_key,
                    aws_secret_access_key=secret_key,
                )
                identity = sts.get_caller_identity()
                account_id = identity["Account"]
                # CC-004: display account info
                try:
                    iam_client = boto3.client(
                        "iam",
                        aws_access_key_id=access_key,
                        aws_secret_access_key=secret_key,
                    )
                    aliases = iam_client.list_account_aliases().get("AccountAliases", [])
                    alias = aliases[0] if aliases else account_id
                except Exception:
                    alias = account_id
                st.success(f"✅ Connected — Account **{alias}** (`{account_id}`) · Region `{regions[0]}`")
            except Exception as e:
                st.error(f"❌ Invalid credentials: {e}")
                return

        # SE-053: Real-time per-service progress using st.status()
        from scanner.engine import run_scan
        from compliance.engine import build_compliance_report

        SCANNER_ICONS = {
            "S3": "🪣", "IAM": "👤", "EC2": "🖥️",
            "RDS": "🗄️", "CloudTrail": "📋",
        }
        progress_bar = st.progress(0)
        status_placeholder = st.empty()

        completed_ref = {"n": 0}  # mutable counter accessible from callback
        total_services = 5

        def _on_progress(service_name: str, completed: int, total: int):
            completed_ref["n"] = completed
            pct = int((completed / total) * 100)
            icon = SCANNER_ICONS.get(service_name, "✅")
            progress_bar.progress(pct, text=f"{icon} {service_name} scan complete ({completed}/{total})")
            status_placeholder.info(
                f"**Scan in progress…** {completed}/{total} services done.  "
                f"Last finished: `{service_name}`"
            )

        try:
            with st.status("🔍 Running CloudSentry scan…", expanded=True) as scan_status:
                st.write(f"Scanning account `{account_id}` across `{', '.join(regions)}`")
                st.write("⚙️ S3 · IAM · EC2 · RDS · CloudTrail — running in parallel…")
                result = run_scan(
                    access_key,
                    secret_key,
                    regions,
                    role_arn=role_arn,
                    progress_callback=_on_progress,
                )
                scan_status.update(
                    label=f"✅ Scan complete — {len(result.findings)} findings",
                    state="complete",
                )

            progress_bar.progress(100, text="✅ All scanners complete")
            status_placeholder.empty()
            st.session_state["scan_result"] = result
            st.session_state["compliance"] = build_compliance_report(result.findings)
        except Exception as e:
            st.error(f"❌ Scan failed: {e}")
            return

    # ── Display Results ──────────────────────────────────────────────────────
    if "scan_result" not in st.session_state:
        # NFR-021: Auto-restore last scan from SQLite on page load/refresh
        try:
            from database import load_last_scan_as_result
            from compliance.engine import build_compliance_report
            restored = load_last_scan_as_result()
            if restored:
                st.session_state["scan_result"] = restored
                st.session_state["compliance"] = build_compliance_report(restored.findings)
                st.toast(
                    f"🔄 Restored last scan from **{restored.account_alias}** "
                    f"({restored.timestamp[:10]})",
                    icon="✅",
                )
        except Exception:
            pass

    if "scan_result" not in st.session_state:
        st.info(
            "👈 Enter your AWS credentials in the sidebar and click **Connect & Scan**.\n\n"
            "Or visit **Demo Mode** to explore with sample data."
        )
        _render_feature_overview()
        return

    _render_scan_results(st.session_state["scan_result"], st.session_state.get("compliance", {}))


def _render_feature_overview():
    st.markdown("---")
    st.markdown("### 🔒 What CloudSentry Checks")
    cols = st.columns(5)
    services = [
        ("🪣", "S3", "Public ACLs, BPA, Encryption,\nVersioning, Logging"),
        ("👤", "IAM", "Root keys, MFA, Password policy,\nStale keys, Wildcard policies"),
        ("🖥️", "EC2", "SSH/RDP open to world,\nUnencrypted EBS, No IMD profile"),
        ("🗄️", "RDS", "Public access, Encryption,\nBackups, Deletion protection"),
        ("📋", "CloudTrail", "Multi-region logging,\nLog validation, Public bucket"),
    ]
    for col, (icon, name, checks) in zip(cols, services):
        with col:
            st.markdown(f"""
            <div style="background:#1E293B;border:1px solid #334155;border-radius:12px;
                        padding:16px;text-align:center;height:140px;">
                <div style="font-size:1.8rem;">{icon}</div>
                <div style="font-weight:700;color:#60A5FA;margin:4px 0;">{name}</div>
                <div style="font-size:0.72rem;color:#94A3B8;">{checks}</div>
            </div>
            """, unsafe_allow_html=True)


def _render_scan_results(result, compliance: dict):
    from scanner.engine import Finding

    findings = result.findings
    cis_score = compliance.get("cis", {}).get("score", 0) if compliance else 0
    nist_score = compliance.get("nist", {}).get("score", 0) if compliance else 0

    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    # ── Row 1: Key Metrics ─────────────────────────────────────────────────
    c1, c2, c3, c4, c5 = st.columns(5)
    score_class = _posture_color_class(result.posture_score)
    c1.metric("🛡️ Posture Score",    f"{result.posture_score:.1f}/100")
    c2.metric("🔴 Critical",         severity_counts["CRITICAL"])
    c3.metric("🟠 High",             severity_counts["HIGH"])
    c4.metric("📊 CIS Compliance",   f"{cis_score:.0f}%")
    c5.metric("📘 NIST Compliance",  f"{nist_score:.0f}%")

    st.markdown(f"""
    <div style="background:#1E293B;border:1px solid #334155;border-radius:8px;
                padding:8px 16px;margin:8px 0;font-size:0.82rem;color:#94A3B8;">
        🏦 <b style="color:#60A5FA;">{result.account_alias}</b> ({result.account_id}) &nbsp;·&nbsp;
        🌍 {', '.join(result.regions)} &nbsp;·&nbsp;
        🕒 {result.timestamp[:19].replace('T',' ')} UTC &nbsp;·&nbsp;
        📋 {result.total_checks} checks · {len(findings)} findings
    </div>
    """, unsafe_allow_html=True)

    # ── Row 2: Charts ──────────────────────────────────────────────────────
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("#### Findings by Severity")
        sev_df = pd.DataFrame([
            {"Severity": s, "Count": severity_counts[s]}
            for s in SEVERITY_ORDER if severity_counts[s] > 0
        ])
        if not sev_df.empty:
            fig_pie = px.pie(
                sev_df, names="Severity", values="Count",
                color="Severity",
                color_discrete_map=SEVERITY_COLORS,
                hole=0.45,
            )
            fig_pie.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#E2E8F0",
                margin=dict(t=10, b=10, l=10, r=10),
                legend=dict(bgcolor="rgba(0,0,0,0)"),
            )
            st.plotly_chart(fig_pie, use_container_width=True)

    with chart_col2:
        st.markdown("#### Findings by Service")
        svc_counts = {}
        for f in findings:
            svc_counts[f.service] = svc_counts.get(f.service, 0) + 1
        svc_df = pd.DataFrame(
            [{"Service": k, "Count": v} for k, v in sorted(svc_counts.items(), key=lambda x: -x[1])]
        )
        if not svc_df.empty:
            fig_bar = px.bar(
                svc_df, x="Service", y="Count",
                color="Count",
                color_continuous_scale=["#1D4ED8", "#EF4444"],
                text="Count",
            )
            fig_bar.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#E2E8F0",
                coloraxis_showscale=False,
                margin=dict(t=10, b=10, l=10, r=10),
                xaxis=dict(gridcolor="#1E293B"),
                yaxis=dict(gridcolor="#1E293B"),
            )
            fig_bar.update_traces(textposition="outside")
            st.plotly_chart(fig_bar, use_container_width=True)

    # ── Row 3: Findings Table ──────────────────────────────────────────────
    st.markdown("#### 🗂️ All Findings")
    filter_col1, filter_col2 = st.columns(2)
    sev_filter = filter_col1.selectbox("Filter by Severity", ["All"] + SEVERITY_ORDER, key="sev_filter")
    svc_filter = filter_col2.selectbox(
        "Filter by Service",
        ["All", "S3", "IAM", "EC2", "RDS", "CLOUDTRAIL"],
        key="svc_filter",
    )

    filtered = findings
    if sev_filter != "All":
        filtered = [f for f in filtered if f.severity == sev_filter]
    if svc_filter != "All":
        filtered = [f for f in filtered if f.service == svc_filter]

    df = _findings_to_df(sorted(filtered, key=lambda f: -f.severity_score))
    if not df.empty:
        styled = df.style.applymap(_color_severity, subset=["Severity"])
        st.dataframe(styled, use_container_width=True, height=300, hide_index=True)
    else:
        st.info("No findings match the current filters.")

    # ── Row 4: Finding Detail ──────────────────────────────────────────────
    st.markdown("#### 🔍 Finding Detail")
    if not filtered:
        st.caption("No findings to display.")
        return

    sorted_findings = sorted(filtered, key=lambda f: -f.severity_score)
    titles = [f"[{f.rule_id}] {f.title}" for f in sorted_findings]
    selected_idx = st.selectbox("Select a finding to inspect:", range(len(titles)), format_func=lambda i: titles[i], key="detail_idx")
    selected = sorted_findings[selected_idx]

    with st.expander(f"📋 {selected.title}", expanded=True):
        d1, d2, d3 = st.columns(3)
        d1.markdown(f"**Severity:** `{selected.severity}` ({selected.severity_score}/10)")
        d2.markdown(f"**Service:** `{selected.service}`")
        d3.markdown(f"**Status:** `{selected.status}`")

        st.markdown("**Resource ARN:**")
        st.code(selected.resource_arn)
        st.markdown(f"**Description:** {selected.description}")

        tag_col1, tag_col2 = st.columns(2)
        with tag_col1:
            if selected.cis_control_ids:
                st.info("🏷️ **CIS Controls:** " + " · ".join(selected.cis_control_ids))
            else:
                st.info("🏷️ **CIS Controls:** None mapped")
        with tag_col2:
            if selected.nist_control_ids:
                st.info("🏛️ **NIST Controls:** " + " · ".join(selected.nist_control_ids))
            else:
                st.info("🏛️ **NIST Controls:** None mapped")

        st.markdown("**📝 Remediation Steps:**")
        st.markdown(selected.remediation_steps)

        st.markdown("**🏗️ Terraform Remediation:**")
        st.code(selected.remediation_terraform, language="hcl")

        st.markdown("**💻 AWS CLI Command:**")
        st.code(selected.remediation_cli, language="bash")

        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            if st.button("🤖 Get AI Explanation", key=f"ai_{selected.rule_id}"):
                with st.spinner("Asking Claude…"):
                    try:
                        from ai.fix_advisor import explain_finding
                        explanation = explain_finding(selected)
                        st.info(explanation)
                    except Exception as e:
                        st.error(f"AI error: {e}")

        with btn_col2:
            if st.button("⚠️ Accept Risk", key=f"risk_{selected.rule_id}"):
                justification = st.text_area("Enter risk acceptance justification:", key=f"just_{selected.rule_id}")
                if justification:
                    selected.status = "accepted_risk"
                    st.success("Risk accepted. Status updated to 'accepted_risk'.")


# ─── Compliance Page ──────────────────────────────────────────────────────────

def _page_compliance():
    st.title("✅ Compliance Dashboard")

    if "compliance" not in st.session_state or "scan_result" not in st.session_state:
        st.warning("No scan data available. Run a scan from the Dashboard or use **Demo Mode**.")
        return

    compliance = st.session_state["compliance"]
    cis = compliance.get("cis", {})
    nist = compliance.get("nist", {})

    tab_cis, tab_nist = st.tabs(["📋 CIS AWS Benchmark v2.0", "📘 NIST SP 800-53 Rev 5"])

    # ── CIS Tab ────────────────────────────────────────────────────────────
    with tab_cis:
        cis_score = cis.get("score", 0)
        st.progress(cis_score / 100, text=f"CIS Compliance: {cis_score:.1f}%")

        m1, m2, m3 = st.columns(3)
        m1.metric("Total Controls", cis.get("total", 0))
        m2.metric("Passing", cis.get("passing", 0), delta=None)
        m3.metric("Failing", cis.get("total", 0) - cis.get("passing", 0))

        controls = cis.get("controls", [])
        if controls:
            cis_df = pd.DataFrame([
                {
                    "ID": c["id"],
                    "Section": c["section"],
                    "Title": c["title"],
                    "Status": c["status"],
                    "Failing Findings": len(c["findings"]),
                }
                for c in controls
            ])
            styled = cis_df.style.applymap(
                lambda v: "background-color:#0d2e1a;color:#22C55E;font-weight:600" if v == "PASS"
                          else "background-color:#4a1010;color:#EF4444;font-weight:600",
                subset=["Status"],
            )
            st.dataframe(styled, use_container_width=True, height=500, hide_index=True)

    # ── NIST Tab ───────────────────────────────────────────────────────────
    with tab_nist:
        nist_score = nist.get("score", 0)
        st.progress(nist_score / 100, text=f"NIST Compliance: {nist_score:.1f}%")

        m1, m2, m3 = st.columns(3)
        m1.metric("Control Families", nist.get("total_families", 0))
        m2.metric("Passing Families", nist.get("passing_families", 0))
        m3.metric("Failing Families", nist.get("total_families", 0) - nist.get("passing_families", 0))

        for family in nist.get("families", []):
            status_icon = "✅" if family["status"] == "PASS" else "❌"
            with st.expander(f"{status_icon} [{family['id']}] {family['name']} — {family['status']}"):
                for ctrl in family["controls"]:
                    ctrl_icon = "✅" if ctrl["status"] == "PASS" else "❌"
                    st.markdown(f"{ctrl_icon} **{ctrl['id']}** — {ctrl['title']} (`{ctrl['status']}`)")
                    if ctrl["findings"]:
                        for finding_title in ctrl["findings"]:
                            st.caption(f"  ↳ {finding_title}")


# ─── Reports Page ─────────────────────────────────────────────────────────────

def _page_reports():
    st.title("📄 Reports & Exports")

    if "scan_result" not in st.session_state:
        st.warning("No scan data available. Run a scan from the Dashboard or use **Demo Mode**.")
        return

    result = st.session_state["scan_result"]
    compliance = st.session_state.get("compliance", {})
    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in result.findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    # Preview
    st.markdown("### 📊 Report Preview")
    p1, p2, p3 = st.columns(3)
    p1.markdown(f"**Account:** `{result.account_id}`")
    p2.markdown(f"**Posture Score:** `{result.posture_score:.1f}/100`")
    p3.markdown(f"**Scan Date:** `{result.timestamp[:10]}`")

    sev_cols = st.columns(5)
    for col, sev in zip(sev_cols, SEVERITY_ORDER):
        col.metric(sev, severity_counts[sev])

    st.markdown("---")
    st.markdown("### 📥 Download Reports")

    dl_col1, dl_col2 = st.columns(2)

    with dl_col1:
        st.markdown("**📕 PDF Executive Report**")
        st.caption("3-page PDF: Executive summary, all findings table, remediation guide.")
        if st.button("🔄 Generate PDF", key="gen_pdf"):
            with st.spinner("Generating PDF…"):
                try:
                    from reports.pdf_report import generate_pdf
                    pdf_bytes = generate_pdf(result, compliance)
                    st.download_button(
                        label="⬇️ Download PDF Report",
                        data=pdf_bytes,
                        file_name=f"cloudsentry_report_{result.timestamp[:10]}.pdf",
                        mime="application/pdf",
                        key="dl_pdf",
                    )
                    st.success("PDF ready!")
                except Exception as e:
                    st.error(f"PDF generation failed: {e}")

    with dl_col2:
        st.markdown("**📗 CSV Findings Export**")
        st.caption("All findings with severity, controls, remediation steps in CSV format.")
        if st.button("🔄 Generate CSV", key="gen_csv"):
            with st.spinner("Generating CSV…"):
                try:
                    from reports.csv_report import generate_csv
                    csv_str = generate_csv(result)
                    st.download_button(
                        label="⬇️ Download CSV Export",
                        data=csv_str,
                        file_name=f"cloudsentry_findings_{result.timestamp[:10]}.csv",
                        mime="text/csv",
                        key="dl_csv",
                    )
                    st.success("CSV ready!")
                except Exception as e:
                    st.error(f"CSV generation failed: {e}")


# ─── History Page ──────────────────────────────────────────────────────────────

def _page_history():
    st.title("📊 Scan History")

    history = _load_scan_history()
    if not history:
        st.info("No scan history yet. Run a scan from the Dashboard to populate this page.")
        return

    df = pd.DataFrame(history)
    df["Date"] = df["timestamp"].str[:19].str.replace("T", " ")

    # Line chart — posture over time
    st.markdown("### 📈 Posture Score Over Time")
    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["Date"],
        y=df["posture_score"],
        mode="lines+markers",
        name="Posture Score",
        line=dict(color="#3B82F6", width=3),
        marker=dict(size=8, color="#60A5FA"),
        fill="tozeroy",
        fillcolor="rgba(59,130,246,0.1)",
    ))
    fig.add_hline(y=75, line_dash="dash", line_color="#22C55E", annotation_text="Target: 75%")
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#E2E8F0",
        yaxis=dict(range=[0, 100], gridcolor="#1E293B"),
        xaxis=dict(gridcolor="#1E293B"),
        margin=dict(t=20, b=20, l=20, r=20),
    )
    st.plotly_chart(fig, use_container_width=True)

    # History table
    st.markdown("### 📋 All Scans")
    display_cols = ["Date", "account_id", "account_alias", "posture_score", "findings_count"]
    display_df = df[display_cols].rename(columns={
        "account_id": "Account ID",
        "account_alias": "Alias",
        "posture_score": "Posture Score",
        "findings_count": "Findings",
    })
    st.dataframe(display_df, use_container_width=True, hide_index=True)


# ─── Demo Mode Page ───────────────────────────────────────────────────────────

def _page_demo():
    st.title("🎮 Demo Mode — ACME Corp")

    st.info(
        "**Demo Mode** — Viewing synthetic scan results for a fictitious 'acme-production' AWS account. "
        "No AWS credentials required.",
        icon="ℹ️",
    )

    # Load demo data into session state
    if "demo_result" not in st.session_state:
        from scanner.engine import ScanResult
        demo_findings = _load_demo_findings()
        severity_counts = {s: 0 for s in SEVERITY_ORDER}
        for f in demo_findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        total_checks = 50
        passed_checks = total_checks - len(demo_findings)
        st.session_state["demo_result"] = ScanResult(
            scan_id="demo-scan-001",
            account_id="123456789012",
            account_alias="acme-production",
            regions=["us-east-1", "us-west-2"],
            timestamp="2024-01-15T10:30:00+00:00",
            findings=demo_findings,
            posture_score=51.2,
            total_checks=total_checks,
            passed_checks=passed_checks,
            role_arn="",
        )
        from compliance.engine import build_compliance_report
        st.session_state["demo_compliance"] = build_compliance_report(demo_findings)

    demo_result = st.session_state["demo_result"]
    demo_compliance = st.session_state["demo_compliance"]

    # Render same dashboard view
    _render_scan_results(demo_result, demo_compliance)

    st.markdown("---")
    if st.button("🔑 Try With Your AWS Account", key="switch_real"):
        st.info("Switch to the **Dashboard** page in the sidebar and enter your AWS credentials.")


# ─── Main Router ──────────────────────────────────────────────────────────────

def main():
    page = _sidebar()

    if page == "🏠 Dashboard":
        _page_dashboard()
    elif page == "✅ Compliance":
        _page_compliance()
    elif page == "📄 Reports":
        _page_reports()
    elif page == "📊 History":
        _page_history()
    elif page == "🎮 Demo Mode":
        _page_demo()


if __name__ == "__main__":
    main()
