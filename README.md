# ArpStory

ArpStory turns one local ARP/neighbor-table capture into a canonical snapshot and an explainable offline diff. It does not scan the network, run a daemon, resolve names, open ports, or upload data.

## Quick start

From a source checkout on Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m arpstory parse examples/windows-arp.txt --output parsed.json
python -m arpstory diff examples/before.json examples/after.json --output-dir reports/demo --redact
```

The `diff` command writes `report.json`, `report.md`, and a script-free `report.html`. It returns exit code `1` when a change is found, `0` when snapshots are identical, and `2` for invalid input or an operational error. Existing output files are never overwritten.

To capture the current table once, without persistence or network probing:

```powershell
python -m arpstory collect --output snapshots/current.json
```

On Windows it reads `arp -a`; on Linux it prefers `ip neigh` and otherwise uses `arp -an`. Use `--redact` when sharing a report outside the local machine.

## Snapshot contract

JSON snapshots use schema version `1` and contain `captured_at`, `source`, and IPv4 observations keyed by normalized MAC address. Duplicate MAC addresses are rejected because a snapshot must have one authoritative observation per neighbor.

Raw text parsing accepts common Windows `arp -a` output and Linux `ip neigh`/`arp -an` rows. Parsing is bounded to 5 MiB and skips incomplete rows; a file with no complete records is an error.

## Example

```powershell
python -m arpstory demo --output-dir demo-output
```

The committed fixtures show a printer appearing, a NAS moving IP addresses, and a laptop disappearing. They are synthetic and contain no real network data.

## Development

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
python scripts/release_check.py
```

The release check compiles the package, runs the tests, exercises the CLI, and builds `dist/arpstory-0.1.0.pyz`. Runtime dependencies are empty.

## Scope

ArpStory is a point-in-time evidence tool for operators who already have a local neighbor table. Continuous inventory, alerting, active discovery, vendor enrichment, and device identity claims are intentionally out of scope. See [`docs/spec.md`](docs/spec.md) and [`docs/research.md`](docs/research.md).

## License

MIT. See [`LICENSE`](LICENSE).
