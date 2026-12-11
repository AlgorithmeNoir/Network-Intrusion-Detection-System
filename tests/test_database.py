import tempfile
import unittest
from pathlib import Path

from database.repositories import SQLiteStorage


class DatabaseTests(unittest.TestCase):
    def test_persists_window_alert_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "nids.sqlite3"
            window = {
                "window_start": "2024-01-01T00:00:00Z",
                "window_end": "2024-01-01T00:00:10Z",
                "total_packets": 2,
                "total_bytes": 100,
                "average_packet_size": 50.0,
                "unique_destinations": 1,
                "unique_ports": 1,
                "tcp_packet_ratio": 1.0,
                "udp_packet_ratio": 0.0,
                "icmp_packet_count": 0,
                "connection_count": 1,
                "mean_flow_duration_seconds": 1.0,
                "max_flow_duration_seconds": 1.0,
            }
            alert = {
                "alert_id": "test-alert",
                "timestamp": "2024-01-01T00:00:10Z",
                "source": "aggregate",
                "alert_type": "traffic_volume",
                "severity": "high",
                "reason": "packet count over limit",
                "status": "new",
                "rule_id": "traffic_volume.total_packets",
                "window_start": window["window_start"],
                "window_end": window["window_end"],
                "evidence": {"total_packets": 2},
            }

            with SQLiteStorage(database_path) as storage:
                storage.store_window(window)
                storage.store_alert(alert)
                storage.save_baseline(
                    "total_packets", 1, 2.0, 0.0, "2024-01-01T00:00:10Z"
                )

            with SQLiteStorage(database_path) as storage:
                self.assertEqual(len(storage.get_traffic_windows()), 1)
                recent_alerts = storage.get_recent_alerts()
                baseline = storage.get_baseline("total_packets")
                self.assertIsNotNone(baseline)
                self.assertEqual(recent_alerts[0]["evidence"]["total_packets"], 2)
                assert baseline is not None
                self.assertEqual(baseline["sample_count"], 1)
                storage.update_alert_status("test-alert", "reviewed")
                self.assertEqual(
                    storage.get_recent_alerts(status="reviewed")[0]["status"],
                    "reviewed",
                )


if __name__ == "__main__":
    unittest.main()
