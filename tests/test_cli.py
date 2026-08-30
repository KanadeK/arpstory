import json
import tempfile
import unittest
from pathlib import Path

from arpstory.cli import main


class CliTests(unittest.TestCase):
    def test_parse_writes_canonical_json(self) -> None:
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "parsed.json"
            self.assertEqual(main(["parse", str(root / "examples" / "windows-arp.txt"), "--output", str(output)]), 0)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data["observations"][0]["mac"], "aa:bb:cc:00:00:01")

    def test_diff_returns_gate_failure_only_for_changes(self) -> None:
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(
                main(["diff", str(root / "examples/before.json"), str(root / "examples/after.json"), "--output-dir", str(Path(directory) / "report")]),
                1,
            )

    def test_existing_output_is_not_overwritten(self) -> None:
        root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "parsed.json"
            output.write_text("keep", encoding="utf-8")
            self.assertEqual(main(["parse", str(root / "examples/before.json"), "--output", str(output)]), 2)
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")

