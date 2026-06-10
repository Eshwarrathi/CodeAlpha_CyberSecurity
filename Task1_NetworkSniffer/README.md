# Task 1 - Basic Network Sniffer

A Python program that captures live network packets, parses common protocols
(Ethernet, IPv4/IPv6, TCP, UDP, ICMP, ARP, DNS) and prints human-readable
information such as source/destination IPs, protocol, ports, TCP flags and
payloads.

## Files

| File | Purpose |
|------|---------|
| `network_sniffer.py` | Main sniffer. Two backends: **scapy** (recommended) and **raw socket** (Linux fallback). |
| `requirements.txt`   | Python dependencies. |
| `sample_output.txt`  | Example capture output (what the tool prints). |

## Setup

```bash
pip install -r requirements.txt
```

On Windows, also install **Npcap** (https://npcap.com) so scapy can sniff.

## Usage

```bash
# Capture 50 packets via scapy
sudo python network_sniffer.py --engine scapy --count 50

# Capture only TCP/80 traffic
sudo python network_sniffer.py --engine scapy --filter "tcp port 80" --count 20

# Offline PCAP analysis
python network_sniffer.py --engine scapy --pcap some_capture.pcap

# Linux-only: raw socket fallback (no scapy needed)
sudo python network_sniffer.py --engine socket --count 10
```

Packets are written to `captures.log` (text) and `capture.pcap` (binary).

## What you learn

- How the OS networking stack is organised (link / network / transport / app).
- The structure of an IP, TCP, UDP and ICMP header.
- The handshake and flags used in TCP.
- How DNS queries/responses look on the wire.

## Legal notice

Only capture on networks you own or are explicitly authorised to monitor.
