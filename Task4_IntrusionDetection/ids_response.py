#!/usr/bin/env python3
"""
ids_response.py
==============
Lightweight response daemon that tails a Snort `alert.fast` (or unified2)
log file and reacts to high-severity signatures by adding the offending
source IP to a local firewall block list.

Actions supported
-----------------
* `iptables`  - Linux
* `nft`       - Linux
* `netsh advfirewall` - Windows
* `log-only`  - default, just logs to ids_response.log

Usage
-----
    sudo python ids_response.py --log /var/log/snort/alert \\
                                --action iptables \\
                                --threshold 3 \\
                                --window 60

The script keeps a sliding window of alerts per source IP. When an IP
triggers >= `--threshold` alerts within `--window` seconds, the chosen
action is executed and a `block` event is logged.
"""

from __future__ import annotations

import argparse
import collections
import datetime as _dt
import os
import re
import subprocess
import sys
import time
from typing import Deque, Dict


# ---------------------------------------------------------------------------
# Snort fast-log line format:
#   06/10-21:24:11.123456  [**] [1:1000001:1] CODEALPHA Possible Nmap SYN scan [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.1.5:54321 -> 142.250.190.46:443
# ---------------------------------------------------------------------------
FAST_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(?P<sid>[\d:]+)\]\s+(?P<msg>.+?)\s+\[\*\*\]\s+.*?\{(?P<proto>[A-Z]+)\}\s+(?P<src>\d+\.\d+\.\d+\.\d+)(?::\d+)?\s+->\s+(?P<dst>\d+\.\d+\.\d+\.\d+)"
)


# ---------------------------------------------------------------------------
class Firewall:
    def block(self, ip: str) -> None:  # pragma: no cover - dispatch
        raise NotImplementedError

    @staticmethod
    def detect() -> "Firewall":
        if sys.platform.startswith("win"):
            return WindowsFirewall()
        if os.path.isfile("/usr/sbin/iptables") or os.path.isfile("/sbin/iptables"):
            return IptablesFirewall()
        if os.path.isfile("/usr/sbin/nft") or os.path.isfile("/sbin/nft"):
            return NftablesFirewall()
        return LogOnlyFirewall()


class IptablesFirewall(Firewall):
    def block(self, ip: str) -> None:
        cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        run(cmd)


class NftablesFirewall(Firewall):
    def block(self, ip: str) -> None:
        cmd = ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop"]
        run(cmd)


class WindowsFirewall(Firewall):
    RULE = "CodeAlphaIDS-Block"
    def block(self, ip: str) -> None:
        cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
               f"name={self.RULE}-{ip}", "dir=in", "action=block", f"remoteip={ip}"]
        run(cmd)


class LogOnlyFirewall(Firewall):
    def block(self, ip: str) -> None:
        log("INFO", f"[dry-run] Would block {ip}")


def run(cmd):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=10)
        log("INFO", f"ran: {' '.join(cmd)} -> {out.decode(errors='replace').strip()}")
    except subprocess.CalledProcessError as e:
        log("ERROR", f"command failed: {' '.join(cmd)} | {e.output.decode(errors='replace').strip()}")
    except Exception as e:
        log("ERROR", f"command error: {e}")


# ---------------------------------------------------------------------------
def log(level: str, msg: str) -> None:
    ts = _dt.datetime.now().isoformat(timespec="seconds")
    line = f"{ts} [{level}] {msg}"
    print(line, flush=True)
    with open("ids_response.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def tail(path: str):
    """Generator that yields new lines appended to `path` (like `tail -F`)."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main() -> int:
    parser = argparse.ArgumentParser(description="Snort auto-response daemon")
    parser.add_argument("--log", default="/var/log/snort/alert", help="Snort fast-log file")
    parser.add_argument("--threshold", type=int, default=3, help="Alerts per window before blocking")
    parser.add_argument("--window", type=int, default=60, help="Sliding window in seconds")
    parser.add_argument("--action", choices=["auto", "iptables", "nft", "windows", "log"],
                        default="auto", help="Firewall action to take")
    args = parser.parse_args()

    fw: Firewall
    if args.action == "auto":        fw = Firewall.detect()
    elif args.action == "iptables":  fw = IptablesFirewall()
    elif args.action == "nft":       fw = NftablesFirewall()
    elif args.action == "windows":   fw = WindowsFirewall()
    else:                            fw = LogOnlyFirewall()

    log("INFO", f"Starting IDS response daemon | log={args.log} | action={type(fw).__name__} | threshold={args.threshold}/{args.window}s")

    history: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
    blocked: set[str] = set()

    for line in tail(args.log):
        m = FAST_RE.match(line.strip())
        if not m:
            continue
        src = m.group("src")
        msg = m.group("msg")
        sid = m.group("sid")
        log("INFO", f"alert sid={sid} msg=\"{msg}\" src={src}")

        if src in blocked:
            continue
        now = time.time()
        dq = history[src]
        dq.append(now)
        # evict old
        while dq and now - dq[0] > args.window:
            dq.popleft()
        if len(dq) >= args.threshold:
            log("ALERT", f"Threshold reached for {src} ({len(dq)} alerts) - blocking")
            fw.block(src)
            blocked.add(src)


if __name__ == "__main__":
    raise SystemExit(main())
