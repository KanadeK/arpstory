# Synthetic examples

The JSON files are fictional and contain no real network identifiers. `windows-arp.txt` is a
small Windows `arp -a` shaped fixture used to exercise text parsing. The demo intentionally
contains one new device and one IP change.

```powershell
python -m arpstory demo --output-dir demo-output
python -m arpstory parse examples/windows-arp.txt
python -m arpstory diff examples/before.json examples/after.json --output-dir reports/demo
```

`diff` returns `1` when a valid comparison finds changes. That is intentional for CI gates.

