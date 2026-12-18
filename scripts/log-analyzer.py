#!/usr/bin/env python3
"""Rule-based Linux log analyzer. Standard library only."""
from __future__ import annotations
import argparse
import collections
import datetime as dt
import fnmatch
import json
import re
import socket
from pathlib import Path

FAILED_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?.*? from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I),
    re.compile(r"Invalid user .*? from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I),
]
SUCCESS_RE = re.compile(r"Accepted (?:password|publickey|keyboard-interactive).*? from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I)
SUDO_RE = re.compile(r"\bsudo(?:\[\d+\])?:.*COMMAND=", re.I)
SEVERITY_RE = re.compile(r"\b(panic|fatal|critical|emerg|alert|error|err)\b", re.I)
HOST_RE = re.compile(r"^\S+\s+\S+\s+\S+\s+(?P<message>.*)$")

def parse_time(line: str, now: dt.datetime) -> dt.datetime | None:
    # Handles traditional syslog timestamps such as "Dec 17 10:11:12".
    m = re.match(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
    if not m:
        return None
    try:
        parsed = dt.datetime.strptime(f"{now.year} {m.group('stamp')}", "%Y %b %d %H:%M:%S").replace(tzinfo=now.tzinfo)
        if parsed - now > dt.timedelta(days=1):
            parsed = parsed.replace(year=now.year - 1)
        return parsed
    except ValueError:
        return None

def load_config(path: Path) -> dict:
    with path.open(encoding="utf-8") as f:
        cfg = json.load(f)
    required = ("log_root", "report_dir", "failed_login_threshold", "lookback_hours", "include_patterns")
    missing = [k for k in required if k not in cfg]
    if missing:
        raise ValueError("Missing configuration keys: " + ", ".join(missing))
    if int(cfg["failed_login_threshold"]) < 1 or int(cfg["lookback_hours"]) < 1:
        raise ValueError("threshold and lookback_hours must be positive integers")
    return cfg

def analyze(paths: list[Path], threshold: int, lookback_hours: int, now: dt.datetime) -> dict:
    cutoff = now - dt.timedelta(hours=lookback_hours)
    failures = collections.Counter()
    successes = collections.Counter()
    sudo_events, critical_events, scanned, unreadable = [], [], 0, []
    for path in paths:
        try:
            with path.open(encoding="utf-8", errors="replace") as f:
                for line_no, line in enumerate(f, 1):
                    scanned += 1
                    event_time = parse_time(line, now)
                    if event_time and event_time < cutoff:
                        continue
                    for pattern in FAILED_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            failures[match.group("ip")] += 1
                            break
                    match = SUCCESS_RE.search(line)
                    if match:
                        successes[match.group("ip")] += 1
                    if SUDO_RE.search(line):
                        sudo_events.append({"file": str(path), "line": line_no, "event": line.strip()[:300]})
                    if SEVERITY_RE.search(line):
                        critical_events.append({"file": str(path), "line": line_no, "event": line.strip()[:300]})
        except OSError as exc:
            unreadable.append({"file": str(path), "error": str(exc)})
    alerts = [
        {"severity": "HIGH", "type": "repeated_ssh_failures", "source_ip": ip, "count": count,
         "message": f"{count} SSH authentication failures from {ip}"}
        for ip, count in failures.items() if count >= threshold
    ]
    return {
        "generated_at": now.astimezone().isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "lookback_hours": lookback_hours,
        "threshold": threshold,
        "files_scanned": len(paths),
        "lines_scanned": scanned,
        "failed_ssh_by_ip": dict(failures.most_common()),
        "successful_ssh_by_ip": dict(successes.most_common()),
        "alerts": alerts,
        "sudo_events": sudo_events[-100:],
        "critical_events": critical_events[-100:],
        "unreadable_files": unreadable,
    }

def render_markdown(data: dict) -> str:
    lines = [
        "# Central Log Analysis Report", "",
        f"- Generated: {data['generated_at']}",
        f"- Collector: `{data['hostname']}`",
        f"- Lookback: {data['lookback_hours']} hours",
        f"- Files scanned: {data['files_scanned']}",
        f"- Lines scanned: {data['lines_scanned']}", "",
        "## Security alerts", ""
    ]
    if data["alerts"]:
        for alert in data["alerts"]:
            lines.append(f"- **{alert['severity']} — {alert['type']}**: {alert['message']}")
    else:
        lines.append("No repeated SSH failure threshold was reached.")
    for title, key in [("SSH failures by source IP", "failed_ssh_by_ip"),
                       ("Successful SSH logins by source IP", "successful_ssh_by_ip")]:
        lines += ["", f"## {title}", ""]
        if data[key]:
            for e in data[key]:
                safe_event = e["event"].replace(chr(96), chr(39))
                lines.append("- `" + e["file"] + ":" + str(e["line"]) + "` — `" + safe_event + "`")
        else:
            lines.append("No matching events found.")
    for title, key in [("Sudo activity", "sudo_events"), ("Critical/error-like messages", "critical_events")]:
        lines += ["", f"## {title}", ""]
        if data[key]:
            for e in data[key]:
                safe_event = e["event"].replace(chr(96), chr(39))
                lines.append("- `" + e["file"] + ":" + str(e["line"]) + "` — `" + safe_event + "`")
        else:
            lines.append("No matching events found.")
    if data["unreadable_files"]:
        lines += ["", "## Files that could not be read", ""]
        lines += [f"- `{e['file']}`: {e['error']}" for e in data["unreadable_files"]]
    lines += ["", "> Review findings manually. Log patterns are indicators, not proof of compromise.", ""]
    return "\n".join(lines)

def discover_files(root: Path, patterns: list[str]) -> list[Path]:
    found = []
    if not root.exists():
        raise FileNotFoundError(f"Log root does not exist: {root}")
    for path in root.rglob("*"):
        if path.is_file() and any(fnmatch.fnmatch(path.name, p) for p in patterns):
            found.append(path)
    return sorted(found)

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="JSON configuration file")
    parser.add_argument("--log-root", type=Path)
    parser.add_argument("--report-dir", type=Path)
    parser.add_argument("--threshold", type=int)
    parser.add_argument("--lookback-hours", type=int)
    args = parser.parse_args()
    default_cfg = Path(__file__).resolve().parents[1] / "config" / "log-analysis.json"
    cfg = load_config(args.config or default_cfg)
    root = args.log_root or Path(cfg["log_root"])
    report_dir = args.report_dir or Path(cfg["report_dir"])
    threshold = args.threshold or int(cfg["failed_login_threshold"])
    hours = args.lookback_hours or int(cfg["lookback_hours"])
    paths = discover_files(root, cfg["include_patterns"])
    now = dt.datetime.now().astimezone()
    data = analyze(paths, threshold, hours, now)
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    json_path = report_dir / f"report-{stamp}.json"
    md_path = report_dir / f"report-{stamp}.md"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(data), encoding="utf-8")
    print(f"Scanned {data['files_scanned']} files / {data['lines_scanned']} lines.")
    print(f"JSON: {json_path}\nMarkdown: {md_path}")
    print(f"Alerts: {len(data['alerts'])}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
