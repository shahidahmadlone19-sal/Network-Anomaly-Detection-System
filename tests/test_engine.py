
import unittest
from unittest.mock import patch

from nids.engine import DetectionEngine


class EngineTests(unittest.TestCase):

    def test_port_scan_creates_alert(self):
        """Test rule-based port scan detection."""

        engine = DetectionEngine()

        flow = {
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "packets": 20,
            "bytes": 2000,
            "dst_ports": list(range(20, 40)),
            "syn_count": 20,
            "icmp_count": 0,
            "duration": 1
        }

        with patch("nids.engine.add_alert"):
            result = engine.process_flow(flow)

        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["alerts_created"], 1)

    def test_normal_flow_no_alert(self):
        """Normal traffic should not generate an alert."""

        engine = DetectionEngine()

        flow = {
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "packets": 2,
            "bytes": 200,
            "dst_ports": [443],
            "syn_count": 1,
            "icmp_count": 0,
            "duration": 1
        }

        with patch("nids.engine.add_alert"):
            result = engine.process_flow(flow)

        self.assertEqual(result["risk"], "Normal")
        self.assertEqual(result["alerts_created"], 0)

    def test_multiple_packets_are_aggregated(self):
        """Packets should be combined into one traffic window."""

        from scapy.all import IP, TCP

        engine = DetectionEngine()

        with patch("nids.engine.add_alert"):
            for port in range(20, 35):
                packet = (
                    IP(src="10.0.0.2", dst="10.0.0.1")
                    / TCP(sport=50000, dport=port, flags="S")
                )

                engine.process_packet(packet)

            engine.flush_pending()

        flows = engine.recent_flows()

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["packets"], 15)
        self.assertEqual(flows[0]["unique_ports"], 15)

    def test_aggregated_packets_detect_port_scan(self):
        """Different destination ports should trigger port scan detection."""

        from scapy.all import IP, TCP

        engine = DetectionEngine()

        with patch("nids.engine.add_alert") as mock_alert:

            for port in range(20, 35):
                packet = (
                    IP(src="10.0.0.2", dst="10.0.0.1")
                    / TCP(sport=50000, dport=port, flags="S")
                )

                engine.process_packet(packet)

            engine.flush_pending()

            self.assertTrue(mock_alert.called)

        events = engine.recent_events()

        self.assertTrue(
            any(event["category"] == "Port Scan" for event in events)
        )


if __name__ == "__main__":
    unittest.main()
