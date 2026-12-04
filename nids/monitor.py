
from threading import Thread, Event, Lock


class NetworkMonitor:

    def __init__(self, engine):
        self.engine = engine
        self.thread = None
        self.stop_event = Event()
        self.interface = None
        self.running = False
        self.lock = Lock()

    def start(self, interface=None):

        with self.lock:
            if self.running:
                return True, "Capture already running"

            try:
                from scapy.all import sniff
            except Exception as error:
                return False, f"Scapy unavailable: {error}"

            self.interface = interface or None
            self.stop_event.clear()
            self.running = True

        def run():

            try:
                while not self.stop_event.is_set():

                    sniff(
                        iface=self.interface,
                        prn=self.engine.process_packet,
                        store=False,
                        timeout=1
                    )

            except Exception as error:
                print("Capture error:", error)

            finally:
                try:
                    # Analyze remaining traffic windows
                    self.engine.flush_pending()
                except Exception as error:
                    print("Flow flush error:", error)

                with self.lock:
                    self.running = False

        self.thread = Thread(target=run, daemon=True)
        self.thread.start()

        return (
            True,
            "Live packet capture started. "
            "Administrator rights/Npcap may be required on Windows."
        )

    def stop(self):

        self.stop_event.set()

        # Wait briefly for capture thread to finish
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=3)

        with self.lock:
            if self.thread is None or not self.thread.is_alive():
                self.running = False
