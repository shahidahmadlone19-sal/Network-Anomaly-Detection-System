
from datetime import datetime
from collections import deque
from threading import Lock
import os
import time

from .database import add_alert


# Configuration
MODEL_PATH = os.path.join("models", "isolation_forest.joblib")
FLOW_WINDOW_SECONDS = 10
MAX_ACTIVE_FLOWS = 5000


class DetectionEngine:

    def __init__(self):
        self.lock = Lock()

        self.flows = deque(maxlen=100)
        self.events = deque(maxlen=100)

        # Active traffic windows waiting to be analyzed
        self.active_flows = {}

        self.packets = 0
        self.model = None
        self.ml_enabled = False

        self._load_model()

    def _load_model(self):
        """Load the trained Isolation Forest model if available."""
        try:
            import joblib

            if os.path.exists(MODEL_PATH):
                self.model = joblib.load(MODEL_PATH)
                self.ml_enabled = True

        except Exception as error:
            print(f"ML model unavailable: {error}")
            self.model = None
            self.ml_enabled = False

    def status(self):
        return {
            "rules": "Active",
            "isolation_forest": (
                "Active" if self.ml_enabled
                else "Not trained / unavailable"
            ),
            "hybrid": "Active (rules + ML when model is available)",
            "model_loaded": self.ml_enabled
        }

    def process_packet(self, packet):
        """
        Aggregate packets into time-window flows.

        Packets are grouped by source IP, destination IP,
        and protocol for a 10-second window.
        """
        try:
            from scapy.all import IP, TCP, UDP, ICMP

            if IP not in packet:
                return

            ip = packet[IP]

            if TCP in packet:
                proto = "TCP"
                sport = int(packet[TCP].sport)
                dport = int(packet[TCP].dport)
                syn = 1 if int(packet[TCP].flags) & 2 else 0
                icmp = 0

            elif UDP in packet:
                proto = "UDP"
                sport = int(packet[UDP].sport)
                dport = int(packet[UDP].dport)
                syn = 0
                icmp = 0

            elif ICMP in packet:
                proto = "ICMP"
                sport = 0
                dport = 0
                syn = 0
                icmp = 1

            else:
                proto = "OTHER"
                sport = 0
                dport = 0
                syn = 0
                icmp = 0

            now = time.monotonic()
            packet_size = len(packet)

            key = (ip.src, ip.dst, proto)
            expired_flows = []
            overflow_flow = None

            with self.lock:

                # Find and remove expired windows
                for flow_key, flow in list(self.active_flows.items()):
                    if now - flow["_last_seen"] >= FLOW_WINDOW_SECONDS:
                        expired_flows.append(self.active_flows.pop(flow_key))

                # Create a new window if needed
                if key not in self.active_flows:

                    # Prevent unlimited memory growth
                    if len(self.active_flows) >= MAX_ACTIVE_FLOWS:
                        oldest_key = min(
                            self.active_flows,
                            key=lambda k: self.active_flows[k]["_last_seen"]
                        )
                        overflow_flow = self.active_flows.pop(oldest_key)

                    self.active_flows[key] = {
                        "timestamp": datetime.now().isoformat(
                            timespec="seconds"
                        ),
                        "src_ip": ip.src,
                        "dst_ip": ip.dst,
                        "protocol": proto,
                        "src_port": sport,
                        "dst_port": dport,
                        "packets": 0,
                        "bytes": 0,
                        "dst_ports": set(),
                        "syn_count": 0,
                        "icmp_count": 0,
                        "duration": 0.0,
                        "_first_seen": now,
                        "_last_seen": now
                    }

                # Update the current traffic window
                flow = self.active_flows[key]

                flow["packets"] += 1
                flow["bytes"] += packet_size
                flow["_last_seen"] = now
                flow["duration"] = now - flow["_first_seen"]

                if dport:
                    flow["dst_ports"].add(dport)

                flow["syn_count"] += syn
                flow["icmp_count"] += icmp

            # Analyze outside the lock
            for expired in expired_flows:
                self._analyze_window(expired)

            if overflow_flow is not None:
                self._analyze_window(overflow_flow)

        except Exception as error:
            print(f"Packet processing error: {error}")

    def flush_pending(self):
        """
        Analyze all currently active windows.

        Useful when stopping packet capture or ending a test.
        """
        with self.lock:
            pending = list(self.active_flows.values())
            self.active_flows.clear()

        for flow in pending:
            self._analyze_window(flow)

    def _analyze_window(self, flow):
        """Remove internal timing fields and analyze a completed window."""
        clean_flow = {
            key: value
            for key, value in flow.items()
            if not key.startswith("_")
        }

        clean_flow["dst_ports"] = list(clean_flow["dst_ports"])

        self.process_flow(clean_flow)

    def process_flow(self, flow):
        """
        Apply rule-based and optional ML detection
        to a completed flow window.
        """
        now = datetime.now().isoformat(timespec="seconds")
        alerts = []

        ports = set(flow.get("dst_ports", []))
        count = int(flow.get("packets", 1))
        byte_count = int(flow.get("bytes", 0))
        syn = int(flow.get("syn_count", 0))
        icmp = int(flow.get("icmp_count", 0))

        # Rule 1: Port scan detection
        if len(ports) >= 15 or (len(ports) >= 10 and syn >= 8):
            alerts.append((
                "Port Scan",
                "High",
                90,
                f"Source contacted {len(ports)} distinct destination ports "
                "within the flow window; possible port scanning.",
                "Rule"
            ))

        # Rule 2: Excessive ICMP traffic
        if icmp >= 20:
            alerts.append((
                "Excessive ICMP",
                "Medium",
                65,
                f"{icmp} ICMP packets observed in the flow window.",
                "Rule"
            ))

        # Rule 3: High packet volume
        if count >= 100:
            alerts.append((
                "High Connection Volume",
                "Medium",
                60,
                f"{count} packets observed in the flow window.",
                "Rule"
            ))

        # Optional ML anomaly detection
        if self.model is not None:
            try:
                features = [[
                    count,
                    byte_count,
                    len(ports),
                    syn,
                    icmp
                ]]

                ml_label = int(self.model.predict(features)[0])

                if ml_label == -1:
                    alerts.append((
                        "ML Anomaly",
                        "Medium",
                        70,
                        "Isolation Forest classified this flow as anomalous.",
                        "Isolation Forest"
                    ))

            except Exception as error:
                print(f"ML prediction error: {error}")

        # Store generated alerts
        for category, severity, score, description, source in alerts:

            alert = {
                "timestamp": now,
                "src_ip": flow.get("src_ip", "Unknown"),
                "dst_ip": flow.get("dst_ip", "Unknown"),
                "category": category,
                "severity": severity,
                "score": score,
                "description": description,
                "source": source
            }

            add_alert(alert)

            with self.lock:
                self.events.appendleft(alert)

        # Store traffic-flow summary
        record = {
            "timestamp": now,
            "src_ip": flow.get("src_ip", ""),
            "dst_ip": flow.get("dst_ip", ""),
            "protocol": flow.get("protocol", ""),
            "packets": count,
            "bytes": byte_count,
            "unique_ports": len(ports),
            "risk": (
                "High" if any(a[1] == "High" for a in alerts)
                else "Medium" if alerts
                else "Normal"
            )
        }

        with self.lock:
            self.flows.appendleft(record)
            self.packets += count

        return {
            "alerts_created": len(alerts),
            "risk": record["risk"]
        }

    def recent_flows(self):
        with self.lock:
            return list(self.flows)

    def recent_events(self):
        with self.lock:
            return list(self.events)
