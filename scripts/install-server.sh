#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2; exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
read -r -p "Trusted client subnet in CIDR (example 192.168.56.0/24): " CLIENT_CIDR
if [[ ! "$CLIENT_CIDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; then
  echo "Invalid CIDR format."; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y rsyslog python3 logrotate

BACKUP_DIR="/var/backups/project03-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
if [[ -f /etc/rsyslog.d/30-project03-server.conf ]]; then
  cp -a /etc/rsyslog.d/30-project03-server.conf "$BACKUP_DIR/"
fi

install -d -o syslog -g adm -m 0750 /var/log/remote
install -m 0644 "$REPO_DIR/config/rsyslog-server.conf" /etc/rsyslog.d/30-project03-server.conf

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow from "$CLIENT_CIDR" to any port 514 proto tcp
  echo "UFW rule added for $CLIENT_CIDR."
else
  echo "UFW not active/installed. Restrict TCP/514 to $CLIENT_CIDR in your firewall/security group."
fi

install -d -m 0755 /opt/log-monitor/scripts /etc/log-monitor
install -m 0755 "$REPO_DIR/scripts/log-analyzer.py" /opt/log-monitor/scripts/log-analyzer.py
install -m 0755 "$REPO_DIR/scripts/run-analysis.sh" /opt/log-monitor/scripts/run-analysis.sh
install -m 0644 "$REPO_DIR/config/log-analysis.json" /etc/log-monitor/config.json
install -d -o root -g adm -m 0750 /var/log/log-monitor

cat >/etc/logrotate.d/project03 <<'ROTATE'
/var/log/remote/*/*.log /var/log/log-monitor/*.json /var/log/log-monitor/*.md {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    su syslog adm
    sharedscripts
    postrotate
        systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
ROTATE

install -m 0644 "$REPO_DIR/systemd/log-analysis.service" /etc/systemd/system/log-analysis.service
install -m 0644 "$REPO_DIR/systemd/log-analysis.timer" /etc/systemd/system/log-analysis.timer

rsyslogd -N1
systemctl restart rsyslog
systemctl daemon-reload
systemctl enable --now log-analysis.timer

echo
echo "Collector setup complete."
echo "Backup directory: $BACKUP_DIR"
echo "Listening check: ss -lntp | grep ':514'"
echo "Remember: allow TCP/514 only from $CLIENT_CIDR; do not expose it publicly."
