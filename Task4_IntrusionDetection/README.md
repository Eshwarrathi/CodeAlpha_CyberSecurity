# Task 4 - Network Intrusion Detection System

A working NIDS lab:

1. **Snort rules** — `local.rules` covers recon, brute force, web attacks,
   malware/C2 and exploits.
2. **Auto-response daemon** — `ids_response.py` tails the Snort alert log
   and blocks offending IPs via iptables, nftables, or Windows firewall.
3. **Web dashboard** — Flask + Chart.js UI showing real-time KPIs, charts
   and a live alert table.

## Files

| File | Purpose |
|------|---------|
| `snort_rules/local.rules`        | 20+ Snort rules (recon, brute-force, web attacks, malware). |
| `ids_response.py`                | Alert tailer + auto-block daemon. |
| `ids_dashboard.py`               | Flask backend serving `/api/alerts` and `/api/stats`. |
| `ids_dashboard/dashboard.html`   | Dashboard UI. |
| `ids_dashboard/style.css`        | Dashboard styles. |
| `ids_dashboard/app.js`           | Chart.js wiring. |
| `sample_alerts.log`              | 10 sample Snort fast-log lines for testing. |
| `requirements.txt`               | Python deps. |

## Quick start

### 1. Snort (optional - you can also feed `sample_alerts.log`)

```bash
sudo apt-get install snort   # Debian/Ubuntu
sudo snort -A fast -c /etc/snort/snort.conf -i eth0 -l /var/log/snort
```

Add to `/etc/snort/snort.conf`:

```
include $RULE_PATH/local.rules
```

### 2. Auto-response daemon

```bash
sudo python ids_response.py --log /var/log/snort/alert --action iptables --threshold 3 --window 60
```

### 3. Dashboard

```bash
pip install -r requirements.txt
python ids_dashboard.py --log sample_alerts.log --port 8000
```

Open <http://localhost:8000> - charts and the alert table refresh every 5 s.

## Detection coverage

| Category | Examples |
|----------|----------|
| Reconnaissance | Nmap SYN/NULL/XMAS scans, ICMP sweep |
| Brute force | SSH, FTP, RDP, web login |
| Web attacks | SQLi (UNION, OR 1=1), XSS, path traversal, webshell upload |
| Malware / C2 | Metasploit reverse shell, beaconing |
| Exploits | EternalBlue (SMBv1) |
| Policy | Outbound Telnet, ICMP from outside |

## Response actions

* `iptables` - Linux iptables
* `nft` - Linux nftables
* `windows` - `netsh advfirewall`
* `log` - log only (dry run)

Trigger: >= N alerts from the same source IP within W seconds (default 3/60s).
