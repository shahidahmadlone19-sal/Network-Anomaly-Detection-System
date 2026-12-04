import unittest, os, tempfile
from nids.engine import DetectionEngine
class EngineTests(unittest.TestCase):
    def test_port_scan_creates_alert(self):
        e=DetectionEngine()
        r=e.process_flow({"src_ip":"10.0.0.2","dst_ip":"10.0.0.1","protocol":"TCP","packets":20,"bytes":2000,
          "dst_ports":list(range(20,40)),"syn_count":20,"icmp_count":0,"duration":1,"synthetic":True})
        self.assertEqual(r["risk"],"High")
    def test_normal_flow_no_alert(self):
        e=DetectionEngine()
        r=e.process_flow({"src_ip":"10.0.0.2","dst_ip":"10.0.0.1","protocol":"TCP","packets":2,"bytes":200,
          "dst_ports":[443],"syn_count":1,"icmp_count":0,"duration":1,"synthetic":True})
        self.assertEqual(r["risk"],"Normal")
if __name__=="__main__": unittest.main()
