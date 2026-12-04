# AI-Based Network Intrusion Detection and Anomaly Detection System (Hybrid NIDS)

A local, educational defensive monitoring application with a Flask dashboard, Scapy packet capture, rule-based detection, optional Isolation Forest anomaly detection, and SQLite alert history.

## Features
- Four working dashboard tabs: Overview, Live Monitoring, Security Alerts, Detection Engine.
- Real packet metadata capture with Scapy (no packet payload storage).
- Rule alerts for possible port scans, excessive ICMP volume, and high packet volume.
- Optional Isolation Forest model.
- SQLite persistence for alerts.
- Demo mode to verify dashboard/API/database workflows without generating attack traffic.
- Controlled test button creates a clearly labelled synthetic port-scan test event.

## Windows setup
Use Python 3.11 or 3.12 recommended. Python 3.14 may not yet have compatible wheels for every dependency.

1. Extract the ZIP.
2. Open PowerShell in the `Hybrid_NIDS_Final_Project` folder.
3. Create and activate a virtual environment:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   If activation is blocked in this PowerShell window:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   ```
4. Install:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
5. Optional: train the starter Isolation Forest:
   ```powershell
   python train_model.py
   ```
6. Start:
   ```powershell
   python app.py
   ```
7. Open `http://127.0.0.1:5000`.

## Verify every tab
- Click each item in the left navigation; JavaScript switches the visible panel.
- Click **Start demo mode**. The live table and overview flow table should populate.
- Open **Security Alerts**. Demo traffic periodically creates a synthetic port-scan alert. The controlled test button can create one immediately.
- Open **Detection Engine** to see rule and model status.
- Click **Stop** to stop demo/live capture.
- Refresh the page: alert history remains in SQLite.

## Live packet capture on Windows
Install Npcap from its official website and enable WinPcap API-compatible mode. Run PowerShell as Administrator if capture permissions require it. Select a network interface if needed. Only monitor networks and devices for which you have permission. If Scapy cannot open an interface, the dashboard reports the error; demo mode remains available for testing the application.

## Detection logic and limitations
- Port scan heuristic: 15 or more distinct destination ports, or at least 10 ports with 8 or more SYN packets in the observed flow.
- Excessive ICMP heuristic: 20 or more ICMP packets in a flow window.
- High packet volume heuristic: 100 or more packets in a flow window.
- These are starter heuristics, not a production IDS. Thresholds require calibration for the network environment.
- The included Isolation Forest training samples are illustrative only. Do not report accuracy, precision, recall, or F1 based on these examples. For a valid evaluation, collect representative benign and labelled attack traffic in an isolated, authorized lab, split train/test data, and report confusion matrix and metrics.
- A packet callback currently evaluates each packet as a one-packet flow; production-grade flow aggregation/windowing is a future enhancement. Demo mode submits aggregated flow examples to demonstrate the end-to-end workflow.
