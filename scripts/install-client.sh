#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0 <COLLECTOR_PRIVATE_IP>" >&2; exit 1
fi
COLLECTOR_IP="${1:-}"
if [[ ! "$COLLECTOR_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "Usage: sudo bash $0 <COLLECTOR_PRIVATE_IP>"; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y rsyslog
BACKUP="/var/backups/project03-client-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"
TARGET="/etc/rsyslog.d/30-project03-client.conf"
[[ ! -f "$TARGET" ]] || cp -a "$TARGET" "$BACKUP/"

sed "s/COLLECTOR_IP/$COLLECTOR_IP/g" \
  "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/config/rsyslog-client.conf" \
  > "$TARGET"
chmod 0644 "$TARGET"
rsyslogd -N1
systemctl restart rsyslog

echo "Client forwarding configured to $COLLECTOR_IP:514."
echo "Test: logger -p authpriv.warning 'PROJECT03 test message'"
echo "Check: systemctl status rsyslog --no-pager"
echo "Backup directory: $BACKUP"
