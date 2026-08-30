from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from .core import (
    ArpStoryError,
    diff_snapshots,
    load_snapshot,
    now_iso,
    parse_arp_text,
    report_html,
    report_markdown,
    snapshot_dict,
)


def _write(path: Path, content: str) -> None:
    if path.exists():
        raise ArpStoryError(f"refusing to overwrite existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def _collect_text() -> tuple[str, str]:
    system = platform.system()
    if system == "Windows":
        command = ["arp", "-a"]
    elif shutil.which("ip"):
        command = ["ip", "neigh"]
    elif shutil.which("arp"):
        command = ["arp", "-an"]
    else:
        raise ArpStoryError("neither 'ip' nor 'arp' is available for collection")
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except OSError as exc:
        raise ArpStoryError(f"could not run {' '.join(command)}: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit code {result.returncode}"
        raise ArpStoryError(f"{' '.join(command)} failed: {detail}")
    return result.stdout, " ".join(command)


def command_parse(args: argparse.Namespace) -> int:
    snapshot = load_snapshot(Path(args.input))
    payload = json.dumps(snapshot_dict(snapshot), ensure_ascii=False, indent=2) + "\n"
    if args.output:
        _write(Path(args.output), payload)
    else:
        print(payload, end="")
    return 0


def command_collect(args: argparse.Namespace) -> int:
    text, source = _collect_text()
    snapshot = parse_arp_text(text, captured_at=args.at or now_iso(), source=source)
    _write(Path(args.output), json.dumps(snapshot_dict(snapshot), ensure_ascii=False, indent=2) + "\n")
    print(f"collected {len(snapshot.observations)} neighbors into {args.output}")
    return 0


def command_diff(args: argparse.Namespace) -> int:
    report = diff_snapshots(
        load_snapshot(Path(args.before)),
        load_snapshot(Path(args.after)),
        redact_values=args.redact,
    )
    output_dir = Path(args.output_dir)
    _write(output_dir / "report.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    _write(output_dir / "report.md", report_markdown(report))
    _write(output_dir / "report.html", report_html(report))
    total = sum(report["summary"][key] for key in ("added", "removed", "changed_ip", "changed_hostname"))
    print(f"{total} changes; report written to {output_dir}")
    return 1 if total else 0


def command_demo(args: argparse.Namespace) -> int:
    root = Path(__file__).resolve().parents[2] / "examples"
    before = load_snapshot(root / "before.json")
    after = load_snapshot(root / "after.json")
    report = diff_snapshots(before, after)
    output_dir = Path(args.output_dir)
    _write(output_dir / "report.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    _write(output_dir / "report.md", report_markdown(report))
    _write(output_dir / "report.html", report_html(report))
    print(f"demo: {report['summary']['added']} added, {report['summary']['removed']} removed, {report['summary']['changed_ip']} IP changes")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="arpstory", description="Explain changes between local ARP neighbor snapshots.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    parse = sub.add_parser("parse", help="parse a JSON snapshot or raw arp/ip-neigh text")
    parse.add_argument("input")
    parse.add_argument("--output")
    parse.set_defaults(function=command_parse)

    collect = sub.add_parser("collect", help="read the current OS neighbor table once")
    collect.add_argument("--output", required=True)
    collect.add_argument("--at", help="explicit capture time, useful for reproducible automation")
    collect.set_defaults(function=command_collect)

    diff = sub.add_parser("diff", help="compare two snapshots and write offline reports")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--output-dir", required=True)
    diff.add_argument("--redact", action="store_true", help="replace IP and MAC values with stable short digests")
    diff.set_defaults(function=command_diff)

    demo = sub.add_parser("demo", help="run the committed synthetic example")
    demo.add_argument("--output-dir", required=True)
    demo.set_defaults(function=command_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        return args.function(args)
    except ArpStoryError as exc:
        print(f"arpstory: error: {exc}", file=sys.stderr)
        return 2
