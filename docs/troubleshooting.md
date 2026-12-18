# Troubleshooting guide

| Symptom | Checks | Likely fix |
|---|---|---|
| No TCP/514 listener | `ss -lntp \| grep ':514'`; `rsyslogd -N1` | Check module/input config and rsyslog service |
| Client cannot connect | `nc -vz <collector-ip> 514`; firewall/security group | Allow TCP/514 from client subnet only |
| Config syntax failure | `sudo rsyslogd -N1` | Inspect `/etc/rsyslog.d/30-project03-*.conf` |
| Logs not appearing | `systemctl status rsyslog`; `journalctl -u rsyslog` | Check forwarding target and network |
| Host folder missing | `logger "test"` on client; inspect collector permissions | Confirm rsyslog template and write permissions |
| No report generated | `systemctl status log-analysis.timer`; `journalctl -u log-analysis.service` | Check Python path, config and report directory |
| Permission denied | `namei -l /var/log/remote`; `ls -ld` | Correct directory ownership/mode; avoid world-writable logs |
| Disk filling | `df -h`; `du -sh /var/log/remote` | Review retention and log volume |

## Safe diagnostic sequence

1. Validate syntax: `sudo rsyslogd -N1`.
2. Check service: `sudo systemctl status rsyslog --no-pager`.
3. Check listener: `sudo ss -lntp | grep ':514'`.
4. Test network from client: `nc -vz <collector-ip> 514`.
5. Send a harmless `logger` test.
6. Search the collector directory.
7. Inspect timer/service logs.
