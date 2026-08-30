from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MAC_RE = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{12}")
IP_RE = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?![\w:])")


class ArpStoryError(ValueError):
    """An input or report contract error that should be shown to the operator."""


@dataclass(frozen=True)
class Observation:
    ip: str
    mac: str
    hostname: str | None = None
    interface: str | None = None


@dataclass(frozen=True)
class Snapshot:
    captured_at: str
    source: str
    observations: tuple[Observation, ...]


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_mac(raw: str) -> str:
    compact = re.sub(r"[^0-9a-f]", "", raw.lower())
    if len(compact) != 12 or not re.fullmatch(r"[0-9a-f]{12}", compact):
        raise ArpStoryError(f"invalid MAC address: {raw!r}")
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def normalize_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError as exc:
        raise ArpStoryError(f"invalid IP address: {raw!r}") from exc


def _clean_optional(raw: Any, field: str) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str) or len(raw) > 128 or any(ord(char) < 32 for char in raw):
        raise ArpStoryError(f"invalid {field}")
    return raw.strip() or None


def make_snapshot(captured_at: str, source: str, observations: list[Observation]) -> Snapshot:
    if not isinstance(captured_at, str) or not captured_at:
        raise ArpStoryError("captured_at is required")
    if not isinstance(source, str) or not source or len(source) > 128:
        raise ArpStoryError("source must be a non-empty label of at most 128 characters")
    unique: dict[str, Observation] = {}
    for observation in observations:
        if observation.mac in unique:
            raise ArpStoryError(f"duplicate MAC address: {observation.mac}")
        unique[observation.mac] = observation
    return Snapshot(captured_at, source, tuple(sorted(unique.values(), key=lambda item: item.mac)))


def parse_arp_text(text: str, *, captured_at: str | None = None, source: str = "arp-text") -> Snapshot:
    if len(text.encode("utf-8")) > 5 * 1024 * 1024:
        raise ArpStoryError("ARP text exceeds the 5 MiB input limit")
    current_interface: str | None = None
    observations: list[Observation] = []
    for line in text.splitlines():
        interface_match = re.search(r"(?i)^\s*interface:\s*([^\s]+)", line)
        if interface_match:
            current_interface = interface_match.group(1)
        ip_match = IP_RE.search(line)
        mac_match = MAC_RE.search(line)
        if not ip_match or not mac_match:
            linux_match = re.search(r"\(([^)]+)\)\s+at\s+([0-9a-f:.-]+)", line, re.I)
            if linux_match:
                ip_match = re.search(r".+", linux_match.group(1))
                mac_match = re.search(MAC_RE, linux_match.group(2))
        if not ip_match or not mac_match:
            continue
        try:
            ip = normalize_ip(ip_match.group(0))
            mac = normalize_mac(mac_match.group(0))
        except ArpStoryError:
            continue
        interface_match = re.search(r"(?i)\b(?:dev|on)\s+([A-Za-z0-9_.-]+)", line)
        observations.append(
            Observation(ip, mac, interface=interface_match.group(1) if interface_match else current_interface)
        )
    if not observations:
        raise ArpStoryError("no complete IP/MAC neighbor records found")
    return make_snapshot(captured_at or now_iso(), source, observations)


def snapshot_from_dict(data: Any) -> Snapshot:
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ArpStoryError("snapshot schema_version must be 1")
    raw_observations = data.get("observations")
    if not isinstance(raw_observations, list):
        raise ArpStoryError("snapshot observations must be a list")
    observations: list[Observation] = []
    for index, raw in enumerate(raw_observations):
        if not isinstance(raw, dict):
            raise ArpStoryError(f"observations[{index}] must be an object")
        try:
            observations.append(
                Observation(
                    normalize_ip(raw["ip"]),
                    normalize_mac(raw["mac"]),
                    _clean_optional(raw.get("hostname"), "hostname"),
                    _clean_optional(raw.get("interface"), "interface"),
                )
            )
        except KeyError as exc:
            raise ArpStoryError(f"observations[{index}] is missing {exc.args[0]}") from exc
    return make_snapshot(data.get("captured_at"), data.get("source"), observations)


def load_snapshot(path: Path) -> Snapshot:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArpStoryError(f"cannot read {path}: {exc.strerror or exc}") from exc
    if len(raw.encode("utf-8")) > 5 * 1024 * 1024:
        raise ArpStoryError("input exceeds the 5 MiB limit")
    if path.suffix.lower() == ".json":
        try:
            return snapshot_from_dict(json.loads(raw))
        except json.JSONDecodeError as exc:
            raise ArpStoryError(f"invalid JSON: line {exc.lineno} column {exc.colno}") from exc
    return parse_arp_text(raw, source=path.name)


def snapshot_dict(snapshot: Snapshot) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "captured_at": snapshot.captured_at,
        "source": snapshot.source,
        "observations": [asdict(observation) for observation in snapshot.observations],
    }


def redact(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def diff_snapshots(before: Snapshot, after: Snapshot, *, redact_values: bool = False) -> dict[str, Any]:
    old = {item.mac: item for item in before.observations}
    new = {item.mac: item for item in after.observations}

    def public(observation: Observation) -> dict[str, Any]:
        data = asdict(observation)
        if redact_values:
            data["mac"] = f"mac:{redact(observation.mac)}"
            data["ip"] = f"ip:{redact(observation.ip)}"
        return data

    added = [public(new[key]) for key in sorted(new.keys() - old.keys())]
    removed = [public(old[key]) for key in sorted(old.keys() - new.keys())]
    changed_ip = [
        {"before": public(old[key]), "after": public(new[key])}
        for key in sorted(old.keys() & new.keys())
        if old[key].ip != new[key].ip
    ]
    changed_name = [
        {"before": public(old[key]), "after": public(new[key])}
        for key in sorted(old.keys() & new.keys())
        if old[key].hostname != new[key].hostname
    ]
    return {
        "schema_version": 1,
        "before": {"captured_at": before.captured_at, "source": before.source},
        "after": {"captured_at": after.captured_at, "source": after.source},
        "summary": {
            "before_count": len(before.observations),
            "after_count": len(after.observations),
            "added": len(added),
            "removed": len(removed),
            "changed_ip": len(changed_ip),
            "changed_hostname": len(changed_name),
        },
        "added": added,
        "removed": removed,
        "changed_ip": changed_ip,
        "changed_hostname": changed_name,
    }


def report_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# ArpStory neighbor diff",
        "",
        f"Before: `{report['before']['captured_at']}` ({report['before']['source']})  ",
        f"After: `{report['after']['captured_at']}` ({report['after']['source']})",
        "",
        "| Change | Count |",
        "| --- | ---: |",
        f"| Added | {summary['added']} |",
        f"| Removed | {summary['removed']} |",
        f"| IP changes | {summary['changed_ip']} |",
        f"| Hostname changes | {summary['changed_hostname']} |",
        "",
    ]
    sections = [("Added", "added"), ("Removed", "removed")]
    for title, key in sections:
        lines.extend([f"## {title}", ""])
        entries = report[key]
        if not entries:
            lines.append("None.")
        else:
            for entry in entries:
                lines.append(f"- `{entry['ip']}` · `{entry['mac']}`")
        lines.append("")
    for title, key in (("IP changes", "changed_ip"), ("Hostname changes", "changed_hostname")):
        lines.extend([f"## {title}", ""])
        entries = report[key]
        if not entries:
            lines.append("None.")
        else:
            for entry in entries:
                lines.append(f"- `{entry['before']['mac']}`: `{entry['before']}` → `{entry['after']}`")
        lines.append("")
    return "\n".join(lines)


def report_html(report: dict[str, Any]) -> str:
    summary = report["summary"]
    cards = "".join(
        f"<li><strong>{html.escape(label)}</strong><span>{summary[key]}</span></li>"
        for label, key in (("Added", "added"), ("Removed", "removed"), ("IP changes", "changed_ip"), ("Hostname changes", "changed_hostname"))
    )
    body = html.escape(report_markdown(report))
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ArpStory neighbor diff</title>
<style>body{{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#173b3f;background:#f3f7f5}}main{{background:white;padding:1.5rem;border-radius:12px}}ul{{display:flex;gap:1rem;flex-wrap:wrap;padding:0;list-style:none}}li{{border:1px solid #c5d8d2;border-radius:8px;padding:.8rem 1rem;min-width:8rem}}li span{{display:block;font-size:1.5rem}}pre{{white-space:pre-wrap;background:#eef4f1;padding:1rem;border-radius:8px}}</style>
<main><h1>ArpStory neighbor diff</h1><ul>{cards}</ul><pre>{body}</pre></main></html>"""
