#!/usr/bin/env python3
"""
CYS 502 - Threshold experiment helper.
Replays the saved test capture with 3 port-scan thresholds (5, 15, 50)
and prints a results table. Uses the same port-scan rule as ids.py.

Usage:  python3 threshold_test.py all_tests.pcap <Ubuntu IP> <Kali IP>
Example: python3 threshold_test.py all_tests.pcap 192.168.56.20 192.168.56.10
"""
import sys
from scapy.all import rdpcap, IP, TCP

THRESHOLDS = [5, 15, 50]
WINDOW = 5      # seconds, same as ids.py
COOLDOWN = 10   # seconds, same as ids.py

if len(sys.argv) != 4:
    sys.exit("Usage: python3 threshold_test.py all_tests.pcap <Ubuntu IP> <Kali IP>")
pcap_file, victim_ip, attacker_ip = sys.argv[1], sys.argv[2], sys.argv[3]

print("Reading capture...")
packets = rdpcap(pcap_file)


def count_port_scan_alerts(threshold):
    """Run the port-scan rule over the capture. Returns (correct alerts, false alarms)."""
    history, last_alert = {}, {}
    correct, false_alarms = 0, 0
    for pkt in packets:
        if IP not in pkt or TCP not in pkt or pkt[IP].dst != victim_ip:
            continue
        flags = str(pkt[TCP].flags)
        if "S" not in flags or "A" in flags:
            continue
        src, now = pkt[IP].src, float(pkt.time)
        events = history.setdefault(src, [])
        events.append((now, pkt[TCP].dport))
        events[:] = [(t, p) for t, p in events if now - t <= WINDOW]
        if len({p for t, p in events}) >= threshold and now - last_alert.get(src, 0) >= COOLDOWN:
            last_alert[src] = now
            if src == attacker_ip:
                correct += 1
            else:
                false_alarms += 1
    return correct, false_alarms


lines = [
    "| Port-scan threshold | Port-scan alerts (from Kali) | False alarms (other IPs) |",
    "|---|---|---|",
]
for threshold in THRESHOLDS:
    correct, false_alarms = count_port_scan_alerts(threshold)
    lines.append(f"| {threshold} ports | {correct} | {false_alarms} |")

print()
print("\n".join(lines))
with open("threshold_results.txt", "w") as f:
    f.write("\n".join(lines) + "\n")
print("\nSaved to threshold_results.txt - put it in the CYS502_tests folder.")
