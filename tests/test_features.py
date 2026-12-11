import unittest

from features.window_features import FeatureExtractor


class FeatureExtractorTests(unittest.TestCase):
    def test_windows_aggregate_packets_and_bidirectional_flows(self) -> None:
        extractor = FeatureExtractor(window_seconds=10, flow_idle_timeout=30)
        first_packet = {
            "timestamp": "2024-01-01T00:00:00Z",
            "src_ip": "192.0.2.1",
            "dst_ip": "198.51.100.2",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": "TCP",
            "packet_length": 60,
        }
        response_packet = {
            **first_packet,
            "timestamp": "2024-01-01T00:00:05Z",
            "src_ip": "198.51.100.2",
            "dst_ip": "192.0.2.1",
            "src_port": 443,
            "dst_port": 50000,
        }
        self.assertEqual(extractor.process_record(first_packet), [])
        self.assertEqual(extractor.process_record(response_packet), [])

        next_window = {
            **first_packet,
            "timestamp": "2024-01-01T00:00:10Z",
            "protocol": "UDP",
            "packet_length": 40,
        }
        completed = extractor.process_record(next_window)
        self.assertEqual(len(completed), 1)
        self.assertEqual(completed[0]["total_packets"], 2)
        self.assertEqual(completed[0]["total_bytes"], 120)
        self.assertEqual(completed[0]["connection_count"], 1)
        self.assertEqual(completed[0]["max_flow_duration_seconds"], 5)

    def test_invalid_timestamp_is_ignored(self) -> None:
        extractor = FeatureExtractor()
        self.assertEqual(extractor.process_record({"timestamp": "bad"}), [])
        self.assertIsNone(extractor.flush())


if __name__ == "__main__":
    unittest.main()
