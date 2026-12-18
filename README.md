# Project 03 — Centralized Log Analysis & Security Monitoring

A practical Linux infrastructure project that collects logs from multiple Linux hosts with **rsyslog**, organizes them centrally, analyzes authentication and system events, and produces security reports.

## What this demonstrates

- Linux logging and `rsyslog` administration
- Centralized infrastructure observability
- SSH authentication monitoring
- Bash automation and Python standard-library scripting
- Log rotation, retention, systemd timers, firewall controls
- Testing, incident triage, and operational documentation

> **Scope and safety:** This is a lightweight lab/reference implementation, not a SIEM replacement. Run it on systems you administer. Keep the collector on a trusted private network. The default transport is TCP without encryption; use the optional TLS guidance before sending logs over an untrusted network.

## Architecture

```text
  Linux host A                     Linux host B
  journald / syslog                journald / syslog
       |                                |
    rsyslog                          rsyslog
       | TCP 514                       | TCP 514
       +---------------+----------------+
                       |
                       v
              CENTRAL LOG SERVER
              rsyslog (imtcp)
                       |
             /var/log/remote/<host>/
                       |
             log-analyzer.py
                 |         |
           JSON report   Markdown report
                 |
          systemd timer / cron
```

## Repository layout

```text
project-03-centralized-log-analysis/
├── README.md
├── LICENSE
├── .gitignore
├── config/
│   ├── rsyslog-server.conf
│   ├── rsyslog-client.conf
│   └── log-analysis.json
├── scripts/
│   ├── install-server.sh
│   ├── install-client.sh
│   ├── log-analyzer.py
│   ├── run-analysis.sh
│   └── uninstall-lab-config.sh
├── systemd/
│   ├── log-analysis.service
│   └── log-analysis.timer
├── tests/
│   ├── test_analyzer.py
│   └── fixtures/
│       ├── auth.log
│       └── syslog.log
├── docs/
│   ├── architecture.md
│   ├── deployment.md
│   ├── operations-runbook.md
│   ├── security.md
│   └── troubleshooting.md
└── reports/
    └── .gitkeep
```

## Requirements

- Ubuntu 22.04/24.04 or Debian 12 (other systemd-based Linux distributions may need package/service adjustments)
- One collector VM and one or more client VMs
- `rsyslog`, Python 3.9+, systemd
- Network connectivity from clients to collector TCP/514
- `sudo` privileges for installation

## Quick start

### 1. Prepare the collector

On the central log server:

```bash
git clone <YOUR_REPOSITORY_URL>
cd project-03-centralized-log-analysis
sudo bash scripts/install-server.sh
```

The installer asks for the client network in CIDR notation (for example `192.168.56.0/24`). Use your actual lab subnet; do not expose port 514 to the public internet.

### 2. Configure each client

On each Linux client, clone/copy the repository and run:

```bash
sudo bash scripts/install-client.sh <COLLECTOR_PRIVATE_IP>
```

Example:

```bash
sudo bash scripts/install-client.sh 192.168.56.10
```

### 3. Verify collection

On the client:

```bash
logger -p authpriv.warning "PROJECT03 test authentication event"
```

On the collector:

```bash
sudo find /var/log/remote -type f -maxdepth 3 -print
sudo grep -R "PROJECT03 test authentication event" /var/log/remote
```

### 4. Run analysis

```bash
sudo /opt/log-monitor/scripts/run-analysis.sh
```

Reports are written to `/var/log/log-monitor/` by default. Review the latest Markdown report:

```bash
sudo ls -lt /var/log/log-monitor/
sudo less /var/log/log-monitor/report-*.md
```

### 5. Run automated tests

From the repository root:

```bash
python3 -m unittest discover -s tests -v
```

No third-party Python packages are required.

## Detection logic

The analyzer currently identifies:

| Event | Detection |
|---|---|
| SSH failed password | Counts failed password events by source IP |
| Invalid SSH user | Counts invalid-user events by source IP |
| Repeated failures | Flags an IP at or above configured threshold |
| Successful SSH login | Reports accepted public-key/password events |
| Sudo activity | Reports sudo command events when present in logs |
| Critical system messages | Reports `panic`, `fatal`, `critical`, and `emerg`-like messages |
| High-priority syslog | Reports `err`, `error`, `crit`, `alert`, and `emerg` severity patterns |

An alert is an investigation lead, not proof of compromise. NAT, shared jump hosts, scanners, and repeated legitimate mistakes can affect counts.

## Configuration

Edit `config/log-analysis.json` before deployment if desired:

- `failed_login_threshold`: failures from one source IP that trigger a high-priority finding
- `lookback_hours`: age window for events
- `log_root`: directory containing per-host log folders
- `report_dir`: report destination
- `include_patterns`: files to inspect below each host directory

The analyzer accepts explicit paths too:

```bash
python3 scripts/log-analyzer.py --log-root /var/log/remote --report-dir /tmp/project03-report
```

## Operational notes

- The server installer configures rsyslog TCP input and a host-separated log template.
- The client installer forwards syslog/auth facilities to the collector.
- The server installer restricts TCP/514 with UFW when UFW is installed and active.
- Log analysis runs every 5 minutes through a systemd timer.
- Logrotate applies retention to collected logs and generated reports.
- Installers back up files they replace. Review the backup path printed by each installer.

## Important limitations

1. Default rsyslog TCP transport is not encrypted. Do not use across the public internet.
2. The detector is rule-based and intentionally small; it does not correlate all Linux distributions' log formats.
3. Log delivery is not guaranteed during outages unless queues/persistent disk-assisted queues are configured.
4. The analyzer scans files under the configured log root; very large estates need indexing and resource controls.
5. Host identity is derived from the sender hostname. Use DNS/IP controls and network segmentation to reduce spoofing risk.
6. This project does not automatically block IPs or modify firewall rules based on detections.

See `docs/security.md` and `docs/operations-runbook.md` before production-like use.
