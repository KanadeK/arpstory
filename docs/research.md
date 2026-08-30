# Research and scope decision

## Decision

ArpStory is intentionally a narrow, offline ARP/neighbor snapshot normalizer and diff tool. It consumes a table that the operator already obtained and explains changes between two captures. The product is not a network scanner or an always-on inventory service.

This leaves a small, testable surface: parsers, a versioned evidence format, deterministic comparison, and shareable local reports. It also complements the existing `wifi-weatherglass` project in the parent workspace, whose purpose is current-link analysis and which explicitly does not enumerate nearby clients.

## Public comparison

The adjacent category is established and therefore this project does not claim category-level novelty. The distinction is deliberate scope and data handling:

- [NetAlertX](https://github.com/netalertx/NetAlertX) is a mature network visibility and alerting application with continuous discovery and inventory concerns.
- [NetAlertX documentation](https://docs.netalertx.com/) describes monitoring, discovery, change detection, and notifications.
- [LANimals](https://github.com/GnomeMan4201/LANimals) performs active discovery and service fingerprinting.
- [Tarsier](https://github.com/kapoordeepanshu/tarsier) is passive network asset intelligence built around Suricata data.

ArpStory does none of those larger-system functions. Its value proposition is a reproducible, no-daemon, no-upload evidence transform for a table already in hand. This is a scope decision, not a guarantee that no similar parser exists.

## Rejected directions

- Recurring-payment and personal-finance tools: overlap with local `bill-changelog` and `pulsebudget`, plus a crowded public category.
- EPUB/reference and Unicode-security tooling: strong public implementations and overlap with local document/security utilities.
- Seating, home inventory, and dimensional-analysis tools: existing local or public projects already cover the core workflow.
- Continuous LAN inventory: useful, but materially overlaps mature public systems and would require a much larger trust, persistence, and alerting surface.

## Open limitations

- The first release handles IPv4 neighbor records only.
- Hostnames are accepted only when supplied in JSON; the parser does not perform name resolution.
- MAC addresses are the comparison key, so simultaneous MAC randomization or duplicate observations are not modeled.
- Real operator acceptance still requires running the command against the operator's own platform and deciding whether the generated report is useful for their workflow.
