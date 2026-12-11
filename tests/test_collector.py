import unittest

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from collector.packet_parser import extract_metadata


class PacketParserTests(unittest.TestCase):
    def test_extracts_ip_and_transport_metadata_without_payload(self) -> None:
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.1", dst="198.51.100.2")
            / TCP(sport=12345, dport=443)
            / Raw(load=b"payload must not be stored")
        )

        metadata = extract_metadata(packet)

        self.assertEqual(metadata["ip_version"], 4)
        self.assertEqual(metadata["protocol"], "TCP")
        self.assertEqual(metadata["src_port"], 12345)
        self.assertNotIn("payload", metadata)
        self.assertTrue(metadata["timestamp"].endswith("Z"))

    def test_non_ip_packets_are_classified_as_other(self) -> None:
        metadata = extract_metadata(Ether() / Raw(load=b"data"))
        self.assertIsNone(metadata["ip_version"])
        self.assertEqual(metadata["protocol"], "OTHER")


if __name__ == "__main__":
    unittest.main()
