#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${EUID}" -ne 0 ]]; then echo "Run with sudo."; exit 1; fi
echo "This removes Project 03 configuration only; collected logs/reports are preserved."
rm -f /etc/rsyslog.d/30-project03-server.conf \
      /etc/rsyslog.d/30-project03-client.conf \
      /etc/logrotate.d/project03 \
      /etc/systemd/system/log-analysis.service \
      /etc/systemd/system/log-analysis.timer
systemctl daemon-reload
systemctl restart rsyslog || true
systemctl disable --now log-analysis.timer 2>/dev/null || true
echo "Review UFW rules manually; this script does not delete firewall rules."
echo "Review /opt/log-monitor and /etc/log-monitor manually before removing."
