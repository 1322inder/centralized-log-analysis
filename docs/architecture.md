# Architecture and data flow

## Components

1. **Client rsyslog** reads local syslog facilities and forwards messages over TCP.
2. **Collector rsyslog** listens on TCP/514 and writes messages into host-separated directories.
3. **Log analyzer** scans matching files, applies rule-based detections, and emits JSON plus Markdown.
4. **systemd timer** triggers analysis every five minutes.
5. **logrotate** compresses and retains collected logs/reports for 14 rotations.

## Flow

```text
Client OS logs -> client rsyslog -> TCP/514 -> collector rsyslog
                                             |
                                             v
                                  /var/log/remote/HOST/
                                             |
                                             v
                                      Python analyzer
                                       /          \
                                  JSON report   Markdown report
```

## Design decisions

- TCP is selected over UDP to reduce silent loss on an otherwise healthy connection.
- Per-host directories simplify triage and attribution.
- Python uses only the standard library to keep deployment small.
- Analysis is read-only: it does not kill processes, block addresses, or alter SSH settings.
- The default rules are deliberately explainable and easy to extend.
