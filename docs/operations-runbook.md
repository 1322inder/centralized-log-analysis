# Operations runbook

## Daily/weekly checks

```bash
systemctl is-active rsyslog
systemctl is-active log-analysis.timer
systemctl list-timers log-analysis.timer
ss -lntp | grep ':514'
du -sh /var/log/remote /var/log/log-monitor
```

## Review a finding

1. Open the newest Markdown report.
2. Identify source IP, affected host folder, event count, and time window.
3. Search original logs around the event:
   `grep -R "203.0.113.10" /var/log/remote/`
4. Correlate with successful logins, sudo activity, change windows, VPN/jump-host records, and asset ownership.
5. Escalate according to your organization's incident process.
6. Preserve original logs; do not edit evidence.

## Useful commands

```bash
journalctl -u rsyslog --since "1 hour ago"
journalctl -u log-analysis.service --since today
tail -f /var/log/remote/<hostname>/*.log
logrotate -d /etc/logrotate.d/project03
```

## Restore configuration

Installers save replaced configuration in `/var/backups/project03-*`. Inspect the printed backup directory before restoring. Validate with `rsyslogd -N1` before restarting rsyslog.
