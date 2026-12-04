from datetime import datetime
from collections import deque
from threading import Lock
from .database import add_alert
try:
    import joblib
    MODEL_PATH="models/isolation_forest.joblib"
except Exception: MODEL_PATH=None

class DetectionEngine:
    def __init__(self):
        self.lock=Lock(); self.flows=deque(maxlen=100); self.events=deque(maxlen=100)
        self.packets=0; self.model=None; self.ml_enabled=False
        try:
            import os, joblib
            if os.path.exists(MODEL_PATH):
                self.model=joblib.load(MODEL_PATH); self.ml_enabled=True
        except Exception: pass
    def status(self):
        return {"rules":"Active","isolation_forest":"Active" if self.ml_enabled else "Not trained / unavailable",
                "hybrid":"Active (rules + ML when model is available)","model_loaded":self.ml_enabled}
    def process_packet(self, packet):
        from scapy.all import IP, TCP, UDP, ICMP
        if IP not in packet: return
        ip=packet[IP]; proto="TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "OTHER"
        dport=int(packet[TCP].dport if TCP in packet else packet[UDP].dport if UDP in packet else 0)
        sport=int(packet[TCP].sport if TCP in packet else packet[UDP].sport if UDP in packet else 0)
        flow={"timestamp":datetime.now().isoformat(timespec="seconds"),"src_ip":ip.src,"dst_ip":ip.dst,
              "protocol":proto,"src_port":sport,"dst_port":dport,"packets":1,"bytes":len(packet),
              "dst_ports":[dport] if dport else [],"syn_count":1 if TCP in packet and int(packet[TCP].flags)&2 else 0,
              "icmp_count":1 if ICMP in packet else 0,"duration":1.0}
        self.process_flow(flow)
    def process_flow(self, f):
        now=datetime.now().isoformat(timespec="seconds"); alerts=[]
        ports=set(f.get("dst_ports",[])); count=int(f.get("packets",1)); syn=int(f.get("syn_count",0)); icmp=int(f.get("icmp_count",0))
        if len(ports)>=15 or (len(ports)>=10 and syn>=8):
            alerts.append(("Port Scan","High",90,f"Source contacted {len(ports)} distinct destination ports; possible port scanning.","Rule"))
        if icmp>=20:
            alerts.append(("Excessive ICMP","Medium",65,f"{icmp} ICMP packets observed in the flow window.","Rule"))
        if count>=100:
            alerts.append(("High Connection Volume","Medium",60,f"{count} packets observed in a short flow window.","Rule"))
        ml_label=None
        if self.model is not None:
            try:
                x=[[count,int(f.get("bytes",0)),len(ports),syn,icmp]]
                ml_label=int(self.model.predict(x)[0])
                if ml_label == -1:
                    alerts.append(("ML Anomaly","Medium",70,"Isolation Forest classified this flow as anomalous.","Isolation Forest"))
            except Exception: pass
        for cat,sev,score,desc,source in alerts:
            a={"timestamp":now,"src_ip":f.get("src_ip","Unknown"),"dst_ip":f.get("dst_ip","Unknown"),
               "category":cat,"severity":sev,"score":score,"description":desc,"source":source}
            add_alert(a); self.events.appendleft(a)
        record={"timestamp":now,"src_ip":f.get("src_ip",""),"dst_ip":f.get("dst_ip",""),
          "protocol":f.get("protocol",""),"packets":count,"bytes":int(f.get("bytes",0)),
          "unique_ports":len(ports),"risk":"High" if any(a[1]=="High" for a in alerts) else "Medium" if alerts else "Normal"}
        with self.lock:
            self.flows.appendleft(record)
            self.packets += count
        return {"alerts_created":len(alerts),"risk":record["risk"]}
    def recent_flows(self):
        with self.lock: return list(self.flows)
    def recent_events(self):
        return list(self.events)
