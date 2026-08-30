# ArpStory specification

## Objective

Given two operator-supplied, point-in-time IPv4 neighbor-table snapshots, produce a deterministic report that answers: what appeared, what disappeared, which MAC addresses changed IP, and which optional hostnames changed.

## Inputs

- Version `1` JSON snapshots with one observation per normalized MAC address.
- Raw text from a local Windows `arp -a`, Linux `ip neigh`, or Linux `arp -an` command.
- Maximum input size: 5 MiB.

## Outputs

- Canonical snapshot JSON from `parse` or `collect`.
- `report.json`, `report.md`, and script-free `report.html` from `diff`.
- Stable 12-character SHA-256 digests for IP and MAC values when `--redact` is selected.

## Explicit boundaries

ArpStory performs no active discovery, port probing, DNS lookup, vendor lookup, persistence, background monitoring, alert delivery, or network upload. It reports observations; it does not infer device identity or security risk.

## Success criteria

1. The parser accepts the committed Windows and Linux examples.
2. Invalid schema, malformed addresses, duplicate MACs, missing files, and empty captures fail with a visible error and exit code `2`.
3. Diffs identify added, removed, IP-changed, and hostname-changed observations deterministically.
4. Redacted reports contain no original IP or MAC values.
5. The test suite, CLI demo, and standalone `.pyz` artifact pass the release check.
