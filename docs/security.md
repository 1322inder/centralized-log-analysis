# Security model and hardening

## Required safeguards

- Place collector and clients on a trusted private network.
- Permit inbound TCP/514 only from known client subnet(s).
- Never publish TCP/514 directly to the internet.
- Restrict administrative access to the collector.
- Monitor disk capacity and protect log directories from untrusted writes.
- Keep OS packages patched and synchronize clocks with NTP.
- Treat log data as sensitive: it may contain usernames, IP addresses, hostnames, and command metadata.
- Define retention and access rules that meet your organization's policy.

## Transport encryption

The included client/server configuration uses plain TCP. For networks you do not fully trust, configure rsyslog TLS with a private CA and mutual certificate validation before forwarding any production logs. Do not assume a VPN alone satisfies every compliance requirement.

## Trust and spoofing

A sender can potentially claim a hostname in a syslog message. Restrict network sources, use authenticated TLS, and map sender identities to known assets for stronger attribution.

## Analyzer limitations

- Rule-based matching can produce false positives and false negatives.
- IPv4 patterns are currently detected; IPv6 source parsing is not implemented.
- Traditional syslog timestamps are parsed when present; journal-specific formats may not be.
- A line with no recognizable timestamp is included in the scan.
- No automatic containment is performed by design.

## Production extension ideas

- Mutual TLS and persistent rsyslog queues
- Structured JSON logs and schema validation
- IPv6-aware parsing and distribution-specific parsers
- Alert delivery to an approved email/chat/on-call service
- Central time-series metrics, dashboards, RBAC, immutable storage
- Integration with a full SIEM for correlation and retention controls
