import json
import tempfile
import unittest
from pathlib import Path

from arpstory.core import (
    ArpStoryError,
    diff_snapshots,
    load_snapshot,
    normalize_mac,
    parse_arp_text,
    snapshot_from_dict,
)


class CoreTests(unittest.TestCase):
    def test_normalizes_mac_separators(self) -> None:
        self.assertEqual(normalize_mac("AA-BB-CC-00-00-01"), "aa:bb:cc:00:00:01")

    def test_windows_text_parser(self) -> None:
        snapshot = parse_arp_text(
            "Interface: 192.168.1.4 --- 0x4\n  192.168.1.1 aa-bb-cc-00-00-01 dynamic\n"
        )
        self.assertEqual(snapshot.observations[0].ip, "192.168.1.1")
        self.assertEqual(snapshot.observations[0].interface, "192.168.1.4")

    def test_linux_text_parser(self) -> None:
        snapshot = parse_arp_text("192.168.1.8 dev eth0 lladdr aa:bb:cc:00:00:08 REACHABLE\n")
        self.assertEqual(snapshot.observations[0].interface, "eth0")

    def test_rejects_duplicate_mac(self) -> None:
        with self.assertRaises(ArpStoryError):
            snapshot_from_dict(
                {
                    "schema_version": 1,
                    "captured_at": "now",
                    "source": "test",
                    "observations": [
                        {"ip": "192.168.1.1", "mac": "aa:bb:cc:00:00:01"},
                        {"ip": "192.168.1.2", "mac": "aa:bb:cc:00:00:01"},
                    ],
                }
            )

    def test_diff_detects_all_change_types(self) -> None:
        before = snapshot_from_dict(
            {
                "schema_version": 1,
                "captured_at": "before",
                "source": "x",
                "observations": [
                    {"ip": "192.168.1.1", "mac": "aa:bb:cc:00:00:01", "hostname": "old"},
                    {"ip": "192.168.1.2", "mac": "aa:bb:cc:00:00:02"},
                    {"ip": "192.168.1.3", "mac": "aa:bb:cc:00:00:03"},
                ],
            }
        )
        after = snapshot_from_dict(
            {
                "schema_version": 1,
                "captured_at": "after",
                "source": "y",
                "observations": [
                    {"ip": "192.168.1.9", "mac": "aa:bb:cc:00:00:01", "hostname": "new"},
                    {"ip": "192.168.1.4", "mac": "aa:bb:cc:00:00:04"},
                ],
            }
        )
        report = diff_snapshots(before, after, redact_values=True)
        self.assertEqual(report["summary"], {"before_count": 3, "after_count": 2, "added": 1, "removed": 2, "changed_ip": 1, "changed_hostname": 1})
        self.assertTrue(report["changed_ip"][0]["before"]["ip"].startswith("ip:"))

    def test_loads_json_fixture(self) -> None:
        root = Path(__file__).parents[1]
        snapshot = load_snapshot(root / "examples" / "before.json")
        self.assertEqual(len(snapshot.observations), 3)

    def test_invalid_json_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(ArpStoryError):
                load_snapshot(path)


if __name__ == "__main__":
    unittest.main()

