# Unified Network Digital Twin Streamlit Dashboard

This app combines the previous mid-evaluation prototype into one Ubuntu-hosted Streamlit application:
- Overview and KPIs
- Mininet / Open vSwitch topology inspection
- Zeek `conn.log` traffic analytics
- Snort `fast.log` intrusion alerts
- Ubuntu VM CPU, memory, disk, interface and process health
- Raw log inspection and downloads
- Optional direct device upload of Zeek and Snort logs

## Install on Ubuntu VM

From the Ubuntu terminal:

```bash
cd ~/network-digital-twin
```

Copy `app.py` and `requirements.txt` from this package into that folder, then run:

```bash
python3 -m pip install --user -r requirements.txt
streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

If pip reports an externally-managed-environment error, use a virtual environment:

```bash
cd ~/network-digital-twin
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Open `http://localhost:8501` in the Ubuntu VM browser.

## Default log paths

Zeek:
`~/network-digital-twin/zeek-logs/conn.log`

Snort:
`~/network-digital-twin/fast.log`

The dashboard also checks `/var/log/snort/fast.log` and `/var/log/snort/alert_fast.txt`.
Use the sidebar uploaders to load logs directly if they are elsewhere.

## Important notes

- Keep Mininet running in another terminal while inspecting the topology.
- The topology page inspects Open vSwitch and Linux interface names. It does not create or alter your Mininet topology.
- System health checks are local and read-only. OVS checks use `sudo -n`, so they will not open a password prompt. If permission is denied, the OVS status may show as unavailable.
- The current Snort command may print `alert_fast` to the terminal rather than write a `fast.log`. To persist it, redirect the command output to `~/network-digital-twin/fast.log` in a later capture run, or use the sidebar uploader.
- This is a local monitoring dashboard, not yet a live synchronized digital twin. Streamlit reads the current log snapshot each time the page reruns / Refresh is clicked.
- No demo alerts or fabricated traffic are inserted.
