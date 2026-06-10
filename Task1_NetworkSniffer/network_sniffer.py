"""
network_sniffer.py
==================
Basic Network Packet Sniffer (CodeAlpha Cyber Security - Task 1)

Features
--------
- Captures live network traffic using two backends:
    1) scapy   -> full-featured, requires libpcap/Npcap (recommended)
    2) socket  -> raw-socket fallback, works on Linux without extra deps
- Parses Ethernet II, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP and DNS.
- Displays source/destination IPs, protocol names, ports, flags and payload.
- Saves captured packets to a PCAP file (via scapy) and a human-readable
  log file (`captures.log`).
- Supports a packet-count limit and a BPF-style filter (scapy only).

Usage
-----
    # Capture 50 packets via scapy (Windows/Linux/macOS):
    sudo python network_sniffer.py --engine scapy --count 50

    # Capture 20 TCP packets on port 80:
    sudo python network_sniffer.py --engine scapy --count 20 --filter "tcp port 80"

    # Use the raw-socket fallback (Linux only, no extra packages):
    sudo python network_sniffer.py --engine socket --count 20

    # Offline mode - read from a PCAP file:
    python network_sniffer.py --engine scapy --pcap my_capture.pcap

Legal
-----
Only run this on networks you own or have explicit permission to monitor.
Unauthorized packet capture is illegal in many jurisdictions.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import logging
import sys
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
LOG_FORMAT = "%(message)s"
logging.basicConfig(
    level=logging.INFO,
    format=LOG_FORMAT,
    handlers=[
        logging.FileHandler("captures.log", mode="w", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("sniffer")


# ---------------------------------------------------------------------------
# Pretty printer for packets
# ---------------------------------------------------------------------------
@dataclass
class PacketInfo:
    timestamp: str
    summary: str
    details: str


def _format_hex_dump(data: bytes, max_bytes: int = 64) -> str:
    """Return a short hex-dump of the payload for display."""
    if not data:
        return "<empty>"
    snippet = data[:max_bytes]
    return " ".join(f"{b:02x}" for b in snippet) + ("..." if len(data) > max_bytes else "")


def _print_packet(info: PacketInfo) -> None:
    sep = "-" * 80
    msg = f"\n{sep}\nPacket @ {info.timestamp}\n{info.summary}\n{info.details}\n{sep}"
    log.info(msg)


# ---------------------------------------------------------------------------
# Scapy backend
# ---------------------------------------------------------------------------
def _sniff_with_scapy(count: int, bpf: Optional[str], pcap_in: Optional[str], pcap_out: str) -> int:
    try:
        from scapy.all import (  # type: ignore
            ARP,
            DNS,
            ICMP,
            IP,
            IPv6,
            TCP,
            UDP,
            Ether,
            Raw,
            wrpcap,
        )
        from scapy.all import sniff  # type: ignore
    except ImportError:
        log.error("scapy is not installed. Run: pip install scapy")
        return 1

    captured: list = []

    def _handle(pkt) -> None:
        captured.append(pkt)
        ts = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        summary = pkt.summary()
        details_lines: list[str] = []

        if Ether in pkt:
            eth = pkt[Ether]
            details_lines.append(
                f"  Ethernet: {eth.src} -> {eth.dst} | EtherType=0x{eth.type:04x}"
            )

        if IP in pkt:
            ip = pkt[IP]
            details_lines.append(
                f"  IPv4: {ip.src} -> {ip.dst} | TTL={ip.ttl} | Proto={ip.proto} "
                f"({_proto_name(ip.proto)}) | Len={ip.len}"
            )
        elif IPv6 in pkt:
            ip6 = pkt[IPv6]
            details_lines.append(
                f"  IPv6: {ip6.src} -> {ip6.dst} | TTL={ip6.hlim} | NextHdr={ip6.nh} | PayloadLen={ip6.plen}"
            )

        if TCP in pkt:
            tcp = pkt[TCP]
            details_lines.append(
                f"  TCP: {tcp.sport} -> {tcp.dport} | Flags={tcp.flags!s} | "
                f"Seq={tcp.seq} Ack={tcp.ack} | Window={tcp.window}"
            )
        elif UDP in pkt:
            udp = pkt[UDP]
            details_lines.append(
                f"  UDP: {udp.sport} -> {udp.dport} | Length={udp.len}"
            )
        elif ICMP in pkt:
            icmp = pkt[ICMP]
            details_lines.append(f"  ICMP: type={icmp.type} code={icmp.code}")

        if ARP in pkt:
            arp = pkt[ARP]
            details_lines.append(
                f"  ARP: {arp.psrc} ({arp.hwsrc}) -> {arp.pdst} ({arp.hwdst}) | op={arp.op}"
            )

        if DNS in pkt and pkt[DNS].qd is not None:
            try:
                qname = pkt[DNS].qd.qname.decode(errors="replace")
                details_lines.append(f"  DNS Query: {qname}")
            except Exception:
                pass

        if Raw in pkt:
            raw: bytes = bytes(pkt[Raw].load)
            details_lines.append(f"  Payload ({len(raw)} bytes): {_format_hex_dump(raw)}")

        _print_packet(PacketInfo(ts, summary, "\n".join(details_lines) if details_lines else "  (no parsed layers)"))

    log.info("Starting capture with scapy%s...",
             " (offline pcap: %s)" % pcap_in if pcap_in else "")
    if pcap_in:
        sniff(offline=pcap_in, prn=_handle, store=False)
    else:
        sniff(filter=bpf, prn=_handle, count=count, store=False)

    if captured and pcap_out:
        try:
            wrpcap(pcap_out, captured)
            log.info("Saved %d packets to %s", len(captured), pcap_out)
        except Exception as exc:
            log.warning("Could not write pcap: %s", exc)
    return 0


def _proto_name(proto_num: int) -> str:
    return {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 58: "ICMPv6"}.get(proto_num, "?")


# ---------------------------------------------------------------------------
# Raw-socket backend (Linux-only, IPv4)
# ---------------------------------------------------------------------------
def _sniff_with_socket(count: int) -> int:
    import socket
    import struct

    if sys.platform.startswith("win"):
        log.error("Raw-socket backend is not supported on Windows. Use --engine scapy.")
        return 1

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        log.error("Need root privileges for raw socket. Re-run with sudo.")
        return 1

    log.info("Capturing %d packets with raw socket...", count)
    captured = 0
    while captured < count:
        raw, _ = s.recvfrom(65535)
        captured += 1
        ts = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

        # Ethernet header (14 bytes)
        eth_proto = struct.unpack("!H", raw[12:14])[0]
        if eth_proto != 0x0800:
            log.info("\n%s\n  Non-IPv4 frame (EtherType=0x%04x) | %d bytes", ts, eth_proto, len(raw))
            continue

        # IP header
        ihl = (raw[14] & 0x0F) * 4
        proto = raw[23]
        src_ip = socket.inet_ntoa(raw[26:30])
        dst_ip = socket.inet_ntoa(raw[30:34])
        proto_str = _proto_name(proto)
        details = [f"  IPv4: {src_ip} -> {dst_ip} | Proto={proto} ({proto_str})"]

        if proto == 6:  # TCP
            sport, dport, seq, ack, flags = struct.unpack("!HHIIB", raw[34:34 + 13])
            flag_str = (
                f"URG={bool(flags & 0x20)} ACK={bool(flags & 0x10)} PSH={bool(flags & 0x08)} "
                f"RST={bool(flags & 0x04)} SYN={bool(flags & 0x02)} FIN={bool(flags & 0x01)}"
            )
            details.append(f"  TCP: {sport} -> {dport} | Flags: {flag_str} | Seq={seq} Ack={ack}")
        elif proto == 17:  # UDP
            sport, dport, ulen = struct.unpack("!HHH", raw[34:34 + 6]) + (0,)
            sport, dport, ulen = struct.unpack("!HHHxxxxxx", raw[34:34 + 12])
            details.append(f"  UDP: {sport} -> {dport} | Length={ulen}")
        elif proto == 1:  # ICMP
            icmp_type, icmp_code = raw[34], raw[35]
            details.append(f"  ICMP: type={icmp_type} code={icmp_code}")

        payload = raw[14 + ihl + (20 if proto in (6, 17) else 0):]
        details.append(f"  Payload ({len(payload)} bytes): {_format_hex_dump(payload)}")

        _print_packet(PacketInfo(ts, f"IP packet {src_ip}->{dst_ip} {proto_str}", "\n".join(details)))

    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="CodeAlpha Basic Network Sniffer")
    parser.add_argument("--engine", choices=["scapy", "socket"], default="scapy",
                        help="Capture backend to use (default: scapy)")
    parser.add_argument("--count", type=int, default=10,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("--filter", dest="bpf", default=None,
                        help="BPF filter, e.g. 'tcp port 80' (scapy only)")
    parser.add_argument("--pcap", default=None,
                        help="Read packets from a PCAP file instead of live capture (scapy only)")
    parser.add_argument("--out", default="capture.pcap", help="Output PCAP file (scapy only)")
    args = parser.parse_args()

    log.info("=" * 60)
    log.info(" CodeAlpha Basic Network Sniffer")
    log.info(" Engine: %s | Count: %s | Filter: %s", args.engine, args.count, args.bpf)
    log.info("=" * 60)

    if args.engine == "scapy":
        return _sniff_with_scapy(args.count or 0, args.bpf, args.pcap, args.out)
    return _sniff_with_socket(args.count)


if __name__ == "__main__":
    raise SystemExit(main())
