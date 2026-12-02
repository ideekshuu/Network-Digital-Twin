import re
import subprocess
from pathlib import Path
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

try:
    import psutil
except ImportError:
    psutil = None

st.set_page_config(
    page_title="Network Digital Twin",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------- CONFIG -------------------------
HOME = Path.home()
PROJECT_DIR = HOME / "network-digital-twin"
ZEEK_LOG_DIR = PROJECT_DIR / "zeek-logs"
DEFAULT_CONN_LOG = ZEEK_LOG_DIR / "conn.log"
DEFAULT_SNORT_LOG_CANDIDATES = [
    PROJECT_DIR / "fast.log",
    Path("/var/log/snort/fast.log"),
    Path("/var/log/snort/alert_fast.txt"),
]

# ------------------------- THEME -------------------------
st.markdown("""
<style>
    .stApp { background: #0b1220; color: #e8eef7; }
    [data-testid="stSidebar"] { background: #111c2e; }
    .block-container { padding-top: 1.25rem; padding-bottom: 2rem; max-width: 1500px; }
    [data-testid="stMetric"] {
        background: #152238; border: 1px solid #263a55;
        padding: 15px 16px; border-radius: 13px;
    }
    h1, h2, h3, p, label { color: #e8eef7; }
    .muted { color: #9eb2c8; font-size: .88rem; }
    div[data-testid="stAlert"] { border-radius: 10px; }
</style>
""", unsafe_allow_html=True)

# ------------------------- HELPERS -------------------------
def run_command(command, timeout=4):
    """Run a safe read-only system command; never prompt for sudo password."""
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)

def parse_zeek_tsv(path_or_bytes):
    """Read a Zeek TSV using its own #fields metadata."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        lines = path_or_bytes.decode("utf-8", errors="replace").splitlines()
    else:
        try:
            lines = Path(path_or_bytes).read_text(errors="replace").splitlines()
        except (OSError, TypeError):
            return pd.DataFrame()

    fields = None
    rows = []
    for line in lines:
        if not line:
            continue
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or fields is None:
            continue
        else:
            values = line.split("\t")
            if len(values) == len(fields):
                rows.append(values)

    if not fields or not rows:
        return pd.DataFrame()

    data = pd.DataFrame(rows, columns=fields)
    rename = {
        "id.orig_h": "source_ip", "id.orig_p": "source_port",
        "id.resp_h": "destination_ip", "id.resp_p": "destination_port",
        "proto": "protocol", "orig_bytes": "orig_bytes",
        "resp_bytes": "resp_bytes", "orig_pkts": "orig_pkts",
        "resp_pkts": "resp_pkts",
    }
    data = data.rename(columns=rename)
    for col in ["ts", "duration", "orig_bytes", "resp_bytes",
                "orig_pkts", "resp_pkts", "source_port", "destination_port"]:
        if col in data.columns:
            data[col] = pd.to_numeric(data[col].replace("-", pd.NA), errors="coerce")
    for col in ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "duration"]:
        if col not in data.columns:
            data[col] = 0
        data[col] = data[col].fillna(0)
    if "ts" in data.columns:
        data["timestamp"] = pd.to_datetime(data["ts"], unit="s", errors="coerce")
    data["total_bytes"] = data["orig_bytes"] + data["resp_bytes"]
    data["total_packets"] = data["orig_pkts"] + data["resp_pkts"]
    return data

def parse_snort_fastlog(raw):
    rows = []
    line_re = re.compile(
        r"^(?P<ts>\S+)\s+\[\*\*\]\s+(?P<sid>\[[^\]]+\])\s+"
        r"(?P<msg>.*?)\s+\[\*\*\](?P<rest>.*)$"
    )
    for line in raw.splitlines():
        match = line_re.match(line.strip())
        if not match:
            continue
        rest = match.group("rest")
        proto = re.search(r"\{([^}]+)\}", rest)
        ips = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s+->\s+"
            r"(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?", rest
        )
        classification = re.search(r"\[Classification:\s*(.*?)\]", rest, re.I)
        priority = re.search(r"\[Priority:\s*(\d+)\]", rest, re.I)
        rows.append({
            "timestamp": match.group("ts"),
            "sid": match.group("sid"),
            "signature": match.group("msg").strip(),
            "source": ips.group(1) if ips else "Not parsed",
            "destination": ips.group(2) if ips else "Not parsed",
            "protocol": proto.group(1) if proto else "Unknown",
            "classification": classification.group(1) if classification else "Unclassified",
            "priority": int(priority.group(1)) if priority else None,
        })
    return pd.DataFrame(rows)

def read_text_if_exists(path):
    try:
        return Path(path).read_text(errors="replace")
    except (OSError, TypeError):
        return ""

def get_topology():
    """Inspect the local OVS bridge and Mininet-style interfaces."""
    rc, ovs_text, ovs_err = run_command(["sudo", "-n", "ovs-vsctl", "show"])
    rc2, link_text, _ = run_command(["ip", "-o", "link", "show"])
    rc3, ns_text, _ = run_command(["ip", "netns", "list"])
    rc4, proc_text, _ = run_command(["pgrep", "-af", "mininet|mnexec"])

    bridges = re.findall(r"Bridge\s+\"?([^\"\n]+)\"?", ovs_text) if rc == 0 else []
    ports = sorted(set(re.findall(r"Port\s+\"?([^\"\n]+)\"?", ovs_text))) if rc == 0 else []
    interfaces = []
    for line in link_text.splitlines():
        m = re.search(r":\s+([^:@]+)", line)
        if m:
            interfaces.append(m.group(1))
    mn_interfaces = sorted(
        [name for name in interfaces if re.match(r"s\d+-eth\d+|h\d+-eth\d+", name)]
    )
    mininet_running = bool(proc_text.strip()) or bool(bridges)
    return {
        "ovs_ok": rc == 0,
        "ovs_text": ovs_text,
        "ovs_error": ovs_err,
        "bridges": bridges,
        "ports": ports,
        "interfaces": interfaces,
        "mn_interfaces": mn_interfaces,
        "namespaces": ns_text.splitlines() if rc3 == 0 and ns_text else [],
        "mininet_process": bool(proc_text.strip()),
        "mininet_running": mininet_running,
    }

def get_health(topology):
    checks = []
    checks.append({
        "Component": "Streamlit dashboard", "Status": "Running",
        "Evidence": "This dashboard session is active"
    })
    checks.append({
        "Component": "Open vSwitch",
        "Status": "Detected" if topology["ovs_ok"] and topology["bridges"] else "Not detected / permission needed",
        "Evidence": ", ".join(topology["bridges"]) if topology["bridges"] else (topology["ovs_error"] or "No bridge returned")
    })
    checks.append({
        "Component": "Mininet",
        "Status": "Detected" if topology["mininet_running"] else "Not detected",
        "Evidence": f'{len(topology["mn_interfaces"])} Mininet-style interfaces; process: {topology["mininet_process"]}'
    })
    zeek_running = run_command(["pgrep", "-af", "zeek"])[1]
    checks.append({
        "Component": "Zeek",
        "Status": "Running" if zeek_running else "Not running",
        "Evidence": "Zeek process detected" if zeek_running else "No Zeek process found"
    })
    snort_running = run_command(["pgrep", "-af", "snort"])[1]
    checks.append({
        "Component": "Snort",
        "Status": "Running" if snort_running else "Not running",
        "Evidence": "Snort process detected" if snort_running else "No Snort process found"
    })
    return pd.DataFrame(checks)

# ------------------------- SIDEBAR -------------------------
st.sidebar.title("🛡️ Network Twin")
st.sidebar.caption("Network Monitoring & Intrusion Detection")
page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Topology", "Traffic Analytics", "Intrusion Detection", "System Health", "Raw Logs"],
)
st.sidebar.divider()
st.sidebar.caption("Local Ubuntu VM data sources")
st.sidebar.code(str(PROJECT_DIR), language="text")
refresh = st.sidebar.button("↻ Refresh system & logs", use_container_width=True)

uploaded_zeek = st.sidebar.file_uploader(
    "Optional: upload Zeek conn.log", type=["log", "txt"], key="zeek_upload"
)
uploaded_snort = st.sidebar.file_uploader(
    "Optional: upload Snort fast.log", type=["log", "txt"], key="snort_upload"
)
st.sidebar.caption("Uploaded files override the default log file for this session.")

# ------------------------- LOAD DATA -------------------------
if uploaded_zeek is not None:
    zeek_df = parse_zeek_tsv(uploaded_zeek.getvalue())
    zeek_source = f"Uploaded: {uploaded_zeek.name}"
else:
    zeek_df = parse_zeek_tsv(DEFAULT_CONN_LOG)
    zeek_source = str(DEFAULT_CONN_LOG) if DEFAULT_CONN_LOG.exists() else "No local conn.log found"

if uploaded_snort is not None:
    snort_raw = uploaded_snort.getvalue().decode("utf-8", errors="replace")
    snort_source = f"Uploaded: {uploaded_snort.name}"
else:
    snort_path = next((p for p in DEFAULT_SNORT_LOG_CANDIDATES if p.exists()), None)
    snort_raw = read_text_if_exists(snort_path) if snort_path else ""
    snort_source = str(snort_path) if snort_path else "No default Snort fast.log found"

alerts = parse_snort_fastlog(snort_raw)
topology = get_topology()
health_df = get_health(topology)

st.title("🌐 Network Digital Twin")
st.caption("Unified network topology, traffic analytics, intrusion detection and system health")
st.markdown(
    f'<span class="muted">Zeek source: {zeek_source} &nbsp; | &nbsp; '
    f'Snort source: {snort_source} &nbsp; | &nbsp; '
    f'Updated: {datetime.now().strftime("%d %b %Y, %H:%M:%S")}</span>',
    unsafe_allow_html=True,
)
st.divider()

# ------------------------- OVERVIEW -------------------------
if page == "Overview":
    st.subheader("Network operations overview")
    total_flows = len(zeek_df)
    total_packets = int(zeek_df["total_packets"].sum()) if total_flows else 0
    total_bytes = int(zeek_df["total_bytes"].sum()) if total_flows else 0
    unique_hosts = 0
    if total_flows:
        ips = set(zeek_df.get("source_ip", pd.Series(dtype=str)).dropna().astype(str))
        ips |= set(zeek_df.get("destination_ip", pd.Series(dtype=str)).dropna().astype(str))
        unique_hosts = len(ips)

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Zeek connections", f"{total_flows:,}")
    k2.metric("Packets observed", f"{total_packets:,}")
    k3.metric("Bytes observed", f"{total_bytes:,} B")
    k4.metric("Unique IPs", f"{unique_hosts:,}")
    k5.metric("Snort alerts", f"{len(alerts):,}")

    if not total_flows:
        st.info("No Zeek connection records loaded yet. Start Zeek, generate Mininet traffic, and save/copy conn.log into ~/network-digital-twin/zeek-logs/conn.log. You can also upload conn.log from the sidebar.")
    if not snort_raw:
        st.info("No Snort fast.log found. Your current Snort command prints alerts to the terminal; save its alert output to ~/network-digital-twin/fast.log or upload a fast.log from the sidebar.")

    left, right = st.columns([1.25, 1])
    with left:
        st.markdown("#### Traffic by protocol")
        if total_flows and "protocol" in zeek_df.columns:
            p = zeek_df["protocol"].fillna("Unknown").astype(str).str.upper().value_counts().rename_axis("Protocol").reset_index(name="Flows")
            fig = px.pie(p, names="Protocol", values="Flows", hole=.58)
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", margin=dict(t=20,b=10,l=5,r=5))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.caption("Waiting for Zeek flow records.")
    with right:
        st.markdown("#### Component status")
        st.dataframe(health_df, hide_index=True, use_container_width=True)
        st.caption("Status is based on local read-only process and interface checks.")

    st.markdown("#### Latest Zeek connections")
    if total_flows:
        cols = [c for c in ["timestamp", "source_ip", "source_port", "destination_ip",
                            "destination_port", "protocol", "service", "duration",
                            "total_bytes", "total_packets", "conn_state"] if c in zeek_df.columns]
        st.dataframe(zeek_df[cols].tail(10), use_container_width=True, hide_index=True)
    else:
        st.caption("No flow rows to display.")

# ------------------------- TOPOLOGY -------------------------
elif page == "Topology":
    st.subheader("Mininet / Open vSwitch topology")
    if topology["bridges"]:
        st.success("Open vSwitch bridge(s) detected: " + ", ".join(topology["bridges"]))
    else:
        st.warning("No OVS bridge was detected. Keep the Mininet CLI running in another terminal, then refresh.")
    if topology["mn_interfaces"]:
        st.write("Detected Mininet-style interfaces:", ", ".join(topology["mn_interfaces"]))
    else:
        st.info("No interface matching Mininet names (h1-eth0, s1-eth1, etc.) was detected.")

    # Build a topology view from interfaces actually observed by the OS.
    host_ifaces = sorted([x for x in topology["mn_interfaces"] if re.match(r"h\d+-eth\d+", x)])
    switch_ifaces = sorted([x for x in topology["mn_interfaces"] if re.match(r"s\d+-eth\d+", x)])
    if topology["bridges"] or host_ifaces or switch_ifaces:
        nodes, edges = [], []
        for i, bridge in enumerate(topology["bridges"] or ["OVS bridge not found"]):
            nodes.append((bridge, "switch"))
        for iface in host_ifaces:
            host = iface.split("-")[0]
            if host not in [n[0] for n in nodes]:
                nodes.append((host, "host"))
            switch = re.match(r"(s\d+)", next(iter(topology["bridges"]), "s1")).group(1)
            edges.append((host, switch))
        for iface in switch_ifaces:
            if iface not in [n[0] for n in nodes]:
                nodes.append((iface, "interface"))
        if nodes:
            x_pos = {}
            host_nodes = [n for n,t in nodes if t == "host"]
            switch_nodes = [n for n,t in nodes if t == "switch"]
            other_nodes = [n for n,t in nodes if t == "interface"]
            for i,n in enumerate(host_nodes):
                x_pos[n] = (i - (len(host_nodes)-1)/2, 1)
            for i,n in enumerate(switch_nodes):
                x_pos[n] = (0, 0)
            for i,n in enumerate(other_nodes):
                x_pos[n] = ((i - (len(other_nodes)-1)/2)*.7, -.8)
            edge_x, edge_y = [], []
            for a,b in edges:
                if a in x_pos and b in x_pos:
                    edge_x += [x_pos[a][0], x_pos[b][0], None]
                    edge_y += [x_pos[a][1], x_pos[b][1], None]
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(color="#6686a8", width=3), hoverinfo="skip"))
            colors = {"host":"#23cba7", "switch":"#5aa9ff", "interface":"#f4b860"}
            for kind in ["host", "switch", "interface"]:
                names = [n for n,t in nodes if t == kind]
                if names:
                    fig.add_trace(go.Scatter(
                        x=[x_pos[n][0] for n in names], y=[x_pos[n][1] for n in names],
                        mode="markers+text", text=names, textposition="bottom center",
                        marker=dict(size=35, color=colors[kind], line=dict(width=2,color="white")),
                        name=kind.title(), hovertemplate="%{text}<extra>"+kind+"</extra>"
                    ))
            fig.update_layout(
                template="plotly_dark", height=440, title="Observed interface topology",
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(visible=False), yaxis=dict(visible=False),
                margin=dict(t=60,b=30,l=20,r=20), legend_title=""
            )
            st.plotly_chart(fig, use_container_width=True)
    st.markdown("#### Detected OVS configuration")
    if topology["ovs_text"]:
        st.code(topology["ovs_text"], language="text")
    elif topology["ovs_error"]:
        st.code(topology["ovs_error"], language="text")
    st.markdown("#### Detected interfaces")
    st.write(topology["mn_interfaces"] or "No Mininet interfaces detected")

# ------------------------- TRAFFIC ANALYTICS -------------------------
elif page == "Traffic Analytics":
    st.subheader("Zeek traffic analytics")
    if zeek_df.empty:
        st.warning("No Zeek conn.log data available. Upload a Zeek conn.log or start Zeek and generate traffic.")
    else:
        c1, c2, c3 = st.columns(3)
        c1.metric("Flows", f"{len(zeek_df):,}")
        c2.metric("Total bytes", f"{int(zeek_df['total_bytes'].sum()):,}")
        c3.metric("Total packets", f"{int(zeek_df['total_packets'].sum()):,}")

        a, b = st.columns(2)
        with a:
            proto = zeek_df["protocol"].fillna("Unknown").astype(str).str.upper().value_counts().rename_axis("Protocol").reset_index(name="Flows")
            fig = px.pie(proto, names="Protocol", values="Flows", hole=.5, title="Protocol distribution")
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, use_container_width=True)
        with b:
            direction = pd.DataFrame({
                "Direction": ["Originator → Responder", "Responder → Originator"],
                "Bytes": [zeek_df["orig_bytes"].sum(), zeek_df["resp_bytes"].sum()]
            })
            fig = px.bar(direction, x="Direction", y="Bytes", color="Direction", title="Bytes transferred")
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", showlegend=False)
            st.plotly_chart(fig, use_container_width=True)

        a, b = st.columns(2)
        with a:
            top_src = zeek_df["source_ip"].fillna("Unknown").astype(str).value_counts().head(10).rename_axis("Source IP").reset_index(name="Flows")
            fig = px.bar(top_src, x="Flows", y="Source IP", orientation="h", title="Top source IP addresses")
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, use_container_width=True)
        with b:
            if "conn_state" in zeek_df:
                states = zeek_df["conn_state"].fillna("Unknown").astype(str).value_counts().rename_axis("Connection state").reset_index(name="Count")
                fig = px.bar(states, x="Connection state", y="Count", title="Zeek connection states")
                fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
                st.plotly_chart(fig, use_container_width=True)

        if "timestamp" in zeek_df and zeek_df["timestamp"].notna().any():
            timeline = zeek_df.dropna(subset=["timestamp"]).set_index("timestamp").resample("1min").size().rename("Flows").reset_index()
            fig = px.line(timeline, x="timestamp", y="Flows", markers=True, title="Connection activity over time (1-minute bins)")
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, use_container_width=True)

        st.markdown("#### Flow records")
        st.dataframe(zeek_df, use_container_width=True, hide_index=True)
        st.download_button("Download loaded Zeek data as CSV", zeek_df.to_csv(index=False).encode(), "zeek_connections.csv", "text/csv")

# ------------------------- INTRUSION DETECTION -------------------------
elif page == "Intrusion Detection":
    st.subheader("Snort intrusion detection")
    a, b, c = st.columns(3)
    a.metric("Parsed alerts", f"{len(alerts):,}")
    high = int((alerts["priority"] == 1).sum()) if not alerts.empty and "priority" in alerts else 0
    medium = int((alerts["priority"] == 2).sum()) if not alerts.empty and "priority" in alerts else 0
    c1 = int((alerts["priority"] == 3).sum()) if not alerts.empty and "priority" in alerts else 0
    b.metric("Priority 1", f"{high:,}")
    c.metric("Priority 2 / 3", f"{medium+c1:,}")
    if alerts.empty:
        st.info("No Snort fast.log alert records were parsed. Your current Snort command sends alert_fast output to the terminal; save it to fast.log or upload it using the sidebar.")
    else:
        st.dataframe(alerts, use_container_width=True, hide_index=True)
        if "priority" in alerts and alerts["priority"].notna().any():
            sev = alerts["priority"].fillna(0).astype(int).value_counts().sort_index().rename_axis("Priority").reset_index(name="Alerts")
            fig = px.bar(sev, x="Priority", y="Alerts", title="Alerts by Snort priority")
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, use_container_width=True)
        st.download_button("Download parsed Snort alerts", alerts.to_csv(index=False).encode(), "snort_alerts.csv", "text/csv")
    st.caption("Snort alerts are signature matches, not proof by themselves that a host was compromised.")

# ------------------------- SYSTEM HEALTH -------------------------
elif page == "System Health":
    st.subheader("Local Ubuntu VM system health")
    if psutil:
        cpu = psutil.cpu_percent(interval=0.4)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        n1, n2, n3 = st.columns(3)
        n1.metric("CPU utilization", f"{cpu:.1f}%")
        n2.metric("Memory used", f"{mem.percent:.1f}%", f"{mem.used/1024**3:.1f} / {mem.total/1024**3:.1f} GB")
        n3.metric("Root disk used", f"{disk.percent:.1f}%", f"{disk.used/1024**3:.1f} / {disk.total/1024**3:.1f} GB")
    else:
        st.warning("Install psutil to display CPU, memory and disk metrics: python3 -m pip install psutil")
    st.markdown("#### Service and process checks")
    st.dataframe(health_df, use_container_width=True, hide_index=True)
    st.markdown("#### Network interfaces")
    rc, output, error = run_command(["ip", "-br", "addr"])
    st.code(output if rc == 0 else error, language="text")
    st.caption("These are local VM checks. A process marked 'not running' may simply be stopped between experiments.")

# ------------------------- RAW LOGS -------------------------
elif page == "Raw Logs":
    st.subheader("Raw monitoring logs")
    l, r = st.columns(2)
    with l:
        st.markdown("#### Zeek conn.log")
        if DEFAULT_CONN_LOG.exists():
            st.caption(f"File: {DEFAULT_CONN_LOG}")
            st.code("\n".join(DEFAULT_CONN_LOG.read_text(errors="replace").splitlines()[-25:]), language="text")
            st.download_button("Download local conn.log", DEFAULT_CONN_LOG.read_bytes(), "conn.log", "text/plain")
        else:
            st.info("No default conn.log file found.")
    with r:
        st.markdown("#### Snort fast.log")
        if snort_raw:
            st.caption(f"Source: {snort_source}")
            st.code("\n".join(snort_raw.splitlines()[-25:]), language="text")
        else:
            st.info("No default fast.log file found. Upload it from the sidebar.")

st.divider()
st.caption(
    "Research prototype • Local VM monitoring • Zeek flow records and Snort signature alerts. "
    "Only observed data is displayed; missing telemetry is not fabricated."
)
