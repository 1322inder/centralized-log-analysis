#!/usr/bin/env bash
set -Eeuo pipefail
exec /usr/bin/python3 /opt/log-monitor/scripts/log-analyzer.py \
  --config /etc/log-monitor/config.json
