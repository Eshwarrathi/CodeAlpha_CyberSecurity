"""
ids_dashboard.py — Flask web UI for visualising Snort alerts
============================================================
Reads a Snort fast-log file (default: /var/log/snort/alert), parses each
line and exposes:

    GET  /                  -> HTML dashboard (charts + table)
    GET  /api/alerts        -> JSON list of last 500 alerts
    GET  /api/stats         -> JSON summary (counts by signature, by src IP)

Usage
-----
    python ids_dashboard.py --log /var/log/snort/alert --port 8000

Then open http://localhost:8000
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import time
from flask import Flask, jsonify, render_template, send_from_directory

FAST_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(?P<sid>[\d:]+)\]\s+(?P<msg>.+?)\s+\[\*\*\]"
    r".*?\{(?P<proto>[A-Z]+)\}\s+(?P<src>\d+\.\d+\.\d+\.\d+)(?::\d+)?\s+->\s+(?P<dst>\d+\.\d+\.\d+\.\d+)"
)

app = Flask(__name__, static_folder="ids_dashboard", template_folder="ids_dashboard")

ALERTS: list[dict] = []
STATS = {
    "by_signature": collections.Counter(),
    "by_src":       collections.Counter(),
    "by_proto":     collections.Counter(),
    "by_hour":      collections.Counter(),
}


def parse_file(path: str) -> None:
    """Tail the file and push new alerts into ALERTS / STATS."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = FAST_RE.match(line.strip())
            if not m:
                continue
            entry = m.groupdict()
            ALERTS.append(entry)
            STATS["by_signature"][entry["msg"]] += 1
            STATS["by_src"][entry["src"]] += 1
            STATS["by_proto"][entry["proto"]] += 1
            STATS["by_hour"][entry["ts"][:13]] += 1
    # keep last 500
    del ALERTS[:-500]


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/ids_dashboard/<path:filename>")
def static_files(filename):
    return send_from_directory("ids_dashboard", filename)


@app.route("/api/alerts")
def api_alerts():
    return jsonify(ALERTS[-100:])


@app.route("/api/stats")
def api_stats():
    return jsonify({
        "total":          len(ALERTS),
        "by_signature":   STATS["by_signature"].most_common(10),
        "by_src":         STATS["by_src"].most_common(10),
        "by_proto":       dict(STATS["by_proto"]),
        "by_hour":        dict(sorted(STATS["by_hour"].items())[-24:]),
    })


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--log", default="/var/log/snort/alert")
    p.add_argument("--port", type=int, default=8000)
    args = p.parse_args()
    parse_file(args.log)
    app.run(host="0.0.0.0", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
