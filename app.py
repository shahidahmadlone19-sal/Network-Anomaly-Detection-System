from flask import Flask, render_template, jsonify, request
from nids.database import init_db, get_summary, get_alerts, clear_alerts
from nids.engine import DetectionEngine
from nids.monitor import NetworkMonitor
from nids.demo import DemoTraffic
import os, threading

app = Flask(__name__)
init_db()
engine = DetectionEngine()
monitor = NetworkMonitor(engine)
demo = DemoTraffic(engine)
lock = threading.Lock()

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/api/status")
def status():
    return jsonify({"monitoring": monitor.running or demo.running,
                    "mode": "live" if monitor.running else ("demo" if demo.running else "stopped"),
                    "engine": engine.status(),
                    "summary": {**get_summary(), "packets_observed": engine.packets},
                    "interface": monitor.interface or "Default"})

@app.get("/api/alerts")
def alerts():
    return jsonify(get_alerts(limit=200))

@app.get("/api/traffic")
def traffic():
    return jsonify({"flows": engine.recent_flows(), "events": engine.recent_events()})

@app.get("/api/interfaces")
def interfaces():
    try:
        from scapy.all import get_if_list
        return jsonify({"interfaces": get_if_list()})
    except Exception:
        return jsonify({"interfaces": ["Default"], "note": "Scapy interface enumeration unavailable"})

@app.post("/api/monitor/start")
def start_monitor():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "live")
    if mode == "demo":
        monitor.stop()
        demo.start()
        return jsonify({"ok": True, "mode": "demo", "message": "Demo traffic started"})
    demo.stop()
    ok, message = monitor.start(data.get("interface") or None)
    return jsonify({"ok": ok, "mode": "live", "message": message}), (200 if ok else 400)

@app.post("/api/monitor/stop")
def stop_monitor():
    monitor.stop()
    demo.stop()
    return jsonify({"ok": True, "message": "Monitoring stopped"})

@app.post("/api/alerts/clear")
def clear():
    clear_alerts()
    return jsonify({"ok": True})

@app.post("/api/demo/trigger")
def trigger_demo():
    result = engine.process_flow({"src_ip":"192.168.1.50","dst_ip":"192.168.1.10",
      "protocol":"TCP","packets":35,"bytes":4200,"dst_ports":list(range(20,45)),
      "syn_count":30,"icmp_count":0,"duration":2.0})
    return jsonify({"ok": True, "result": result})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
