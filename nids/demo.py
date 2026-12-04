from threading import Thread, Event
from time import sleep
from random import choice, randint
class DemoTraffic:
    def __init__(self,engine): self.engine=engine; self.stop_event=Event(); self.thread=None; self.running=False
    def start(self):
        if self.running:return
        self.stop_event.clear(); self.running=True
        def run():
            i=0
            while not self.stop_event.is_set():
                i+=1
                if i%5==0:
                    ports=list(range(20,38))
                    flow={"src_ip":"192.168.1.50","dst_ip":"192.168.1.10","protocol":"TCP","packets":25,
                      "bytes":3500,"dst_ports":ports,"syn_count":20,"icmp_count":0,"duration":1,"synthetic":True}
                else:
                    flow={"src_ip":f"192.168.1.{randint(2,40)}","dst_ip":"192.168.1.1","protocol":choice(["TCP","UDP","ICMP"]),
                      "packets":randint(1,8),"bytes":randint(100,1200),"dst_ports":[randint(20,9000)],
                      "syn_count":randint(0,2),"icmp_count":randint(0,2),"duration":1,"synthetic":True}
                self.engine.process_flow(flow); sleep(2)
            self.running=False
        self.thread=Thread(target=run,daemon=True); self.thread.start()
    def stop(self): self.stop_event.set(); self.running=False
