import unittest

from detection.engine import RuleBasedDetector, RuleThresholds
from detection.statistical import StatisticalDetector


class DetectionTests(unittest.TestCase):
    @staticmethod
    def make_window(total_packets: int = 10) -> dict[str, object]:
        return {
            "window_start": "2024-01-01T00:00:00Z",
            "window_end": "2024-01-01T00:00:10Z",
            "total_packets": total_packets,
            "total_bytes": 100,
            "unique_destinations": 1,
            "unique_ports": 1,
            "tcp_packet_ratio": 1.0,
            "udp_packet_ratio": 0.0,
            "icmp_packet_count": 0,
            "connection_count": 1,
        }

    def test_volume_rule_returns_structured_alert(self) -> None:
        detector = RuleBasedDetector(RuleThresholds(max_packets=1))
        window = {
            "window_start": "2024-01-01T00:00:00Z",
            "window_end": "2024-01-01T00:00:10Z",
            "total_packets": 2,
            "total_bytes": 100,
            "unique_destinations": 1,
            "unique_ports": 1,
            "tcp_packet_ratio": 1.0,
            "udp_packet_ratio": 0.0,
            "icmp_packet_count": 0,
            "connection_count": 1,
        }

        alerts = detector.evaluate(window)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "traffic_volume.total_packets")
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertEqual(alerts[0]["status"], "new")
        self.assertEqual(alerts[0]["evidence"]["total_packets"], 2)

    def test_normal_window_does_not_alert(self) -> None:
        detector = RuleBasedDetector()
        window = {
            "window_start": "2024-01-01T00:00:00Z",
            "window_end": "2024-01-01T00:00:10Z",
            "total_packets": 1,
            "total_bytes": 60,
            "unique_destinations": 1,
            "unique_ports": 1,
            "tcp_packet_ratio": 1.0,
            "udp_packet_ratio": 0.0,
            "icmp_packet_count": 0,
            "connection_count": 1,
        }
        self.assertEqual(detector.evaluate(window), [])

    def test_statistical_detector_uses_only_prior_windows(self) -> None:
        statistical_detector = StatisticalDetector(
            minimum_baseline_windows=4,
            history_size=8,
            z_score_threshold=2.0,
        )
        detector = RuleBasedDetector(
            RuleThresholds(max_packets=1000),
            statistical_detector,
        )

        for _ in range(4):
            self.assertEqual(detector.evaluate(self.make_window()), [])

        alerts = detector.evaluate(self.make_window(total_packets=100))
        packet_alert = next(
            alert
            for alert in alerts
            if alert["rule_id"] == "statistical.total_packets"
        )

        self.assertIn("z_score", packet_alert["evidence"]["methods"])
        self.assertEqual(packet_alert["evidence"]["baseline_windows"], 4)
        self.assertEqual(packet_alert["evidence"]["mean"], 10)

    def test_iqr_flags_outlier_when_z_score_is_not_triggered(self) -> None:
        statistical_detector = StatisticalDetector(
            minimum_baseline_windows=4,
            history_size=8,
            z_score_threshold=100.0,
        )
        detector = RuleBasedDetector(
            RuleThresholds(max_packets=1000),
            statistical_detector,
        )
        for value in (10, 11, 12, 13):
            detector.evaluate(self.make_window(total_packets=value))

        alerts = detector.evaluate(self.make_window(total_packets=50))
        packet_alert = next(
            alert
            for alert in alerts
            if alert["rule_id"] == "statistical.total_packets"
        )

        self.assertEqual(packet_alert["evidence"]["methods"], ["iqr"])


if __name__ == "__main__":
    unittest.main()
