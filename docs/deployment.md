# Deployment guide

## Lab topology

Use two Ubuntu/Debian VMs on the same private virtual network.

| Role | Example private IP | Purpose |
|---|---:|---|
| Collector | 192.168.56.10 | Receives and analyzes logs |
| Client 1 | 192.168.56.11 | Sends host logs |
| Client 2 | 192.168.56.12 | Optional second sender |

Replace example addresses with your actual network values.

## Collector installation

1. Confirm the collector has a static/private IP.
2. Clone the repository.
3. Run `sudo bash scripts/install-server.sh`.
4. Enter the client subnet in CIDR format.
5. Validate `sudo rsyslogd -N1`.
6. Confirm listener: `sudo ss -lntp | grep ':514'`.
7. Confirm timer: `systemctl list-timers log-analysis.timer`.

## Client installation

1. Confirm client can reach collector: `ping -c 3 <collector-ip>`.
2. Run `sudo bash scripts/install-client.sh <collector-ip>`.
3. Confirm service: `systemctl status rsyslog --no-pager`.
4. Send a test event: `logger -p user.notice "PROJECT03 client test"`.
5. On collector, search: `sudo grep -R "PROJECT03 client test" /var/log/remote`.

## Generate sample SSH events safely

Do not deliberately expose SSH to the internet. In an isolated lab, make a few failed login attempts against a test VM, or use the supplied fixture files to validate analyzer logic.

## Manual analysis in a development checkout

```bash
python3 scripts/log-analyzer.py \
  --log-root tests/fixtures \
  --report-dir /tmp/project03-report \
  --threshold 5 \
  --lookback-hours 24
```

The fixture directory contains example `auth.log` and `syslog.log` files.
