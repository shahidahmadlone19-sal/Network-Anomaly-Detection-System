from threading import Thread, Event
class NetworkMonitor:
    def __init__(self, engine):
        self.engine=engine; self.thread=None; self.stop_event=Event(); self.interface=None; self.running=False
    def start(self, interface=None):
        if self.running: return True,"Capture already running"
        try:
            from scapy.all import sniff
        except Exception as e: return False,f"Scapy unavailable: {e}"
        self.interface=interface or None; self.stop_event.clear(); self.running=True
        def run():
            try:
                sniff(iface=self.interface, prn=self.engine.process_packet, store=False,
                      stop_filter=lambda p:self.stop_event.is_set())
            except Exception as e:
                print("Capture error:",e)
            finally: self.running=False
        self.thread=Thread(target=run,daemon=True); self.thread.start()
        return True,"Live packet capture started. Administrator rights/Npcap may be required on Windows."
    def stop(self):
        self.stop_event.set()
        self.running=False
