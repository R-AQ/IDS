#!/usr/bin/env python3
"""
CYS 502 - Project 3: Simple Real-Time Intrusion Detection System
Detects: port scans, stealth scans (NULL / FIN / XMAS), SSH brute force.

Live capture:     sudo python3 ids.py enp0s8
Replay a capture: python3 ids.py capture.pcap 192.168.56.20   (the victim's IP)
Stop with Ctrl+C. Alerts are printed and saved to alerts.csv.
"""
import os
import sys
from datetime import datetime
from scapy.all import sniff, IP, TCP, get_if_addr

# ===== Settings (change these numbers for the threshold experiment) =====
PORTSCAN_PORTS = 15    # alert if one IP tries this many different ports...
PORTSCAN_WINDOW = 5    # ...within this many seconds
SSH_ATTEMPTS = 10      # alert if one IP opens this many SSH connections...
SSH_WINDOW = 30        # ...within this many seconds
COOLDOWN = 10          # seconds before the same alert for the same IP can repeat
LOG_FILE = "alerts.csv"

# TCP flag combinations that normal traffic never uses
STEALTH_FLAGS = {"": "NULL scan", "F": "FIN scan", "FPU": "XMAS scan"}

scans = {}       # attacker IP -> list of (time, port) from the last few seconds
ssh_tries = {}   # attacker IP -> list of SSH connection times
last_alert = {}  # (alert name, attacker IP) -> time of the last alert
my_ip = None     # the victim's IP (only traffic sent to it is checked)


def alert(name, src, details, now, first_seen):
    """Print an alert and save it, unless the same alert fired recently."""
    if now - last_alert.get((name, src), 0) < COOLDOWN:
        return
    last_alert[(name, src)] = now

    when = datetime.fromtimestamp(now).strftime("%H:%M:%S")
    latency = round(now - first_seen, 2)   # seconds from first suspicious packet to alert
    print(f"[{when}] ALERT: {name} from {src} | {details} | latency {latency}s")

    new_file = not os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a") as f:
        if new_file:
            f.write("time,alert,attacker_ip,details,latency_s\n")
        f.write(f"{when},{name},{src},{details},{latency}\n")


def check_packet(pkt):
    """Called by Scapy for every captured packet."""
    if IP not in pkt or TCP not in pkt:
        return
    src, dst = pkt[IP].src, pkt[IP].dst
    if my_ip and dst != my_ip:
        return                                  # ignore the victim's own outgoing traffic

    port = pkt[TCP].dport
    flags = str(pkt[TCP].flags)                 # e.g. "S", "SA", "F", "FPU"
    now = float(pkt.time)

    # Rule 1: stealth scans (one packet is enough)
    if flags in STEALTH_FLAGS:
        alert(STEALTH_FLAGS[flags], src, f"port {port}", now, now)
        return

    # From here on, only new connection attempts matter (SYN without ACK)
    if "S" not in flags or "A" in flags:
        return

    # Rule 2: port scan (many different ports in a short time)
    history = scans.setdefault(src, [])
    history.append((now, port))
    history[:] = [(t, p) for t, p in history if now - t <= PORTSCAN_WINDOW]  # keep recent only
    ports = {p for t, p in history}
    if len(ports) >= PORTSCAN_PORTS:
        alert("Port scan", src, f"{len(ports)} ports in {PORTSCAN_WINDOW}s", now, history[0][0])

    # Rule 3: SSH brute force (many connections to port 22 in a short time)
    if port == 22:
        tries = ssh_tries.setdefault(src, [])
        tries.append(now)
        tries[:] = [t for t in tries if now - t <= SSH_WINDOW]               # keep recent only
        if len(tries) >= SSH_ATTEMPTS:
            alert("SSH brute force", src, f"{len(tries)} connections in {SSH_WINDOW}s", now, tries[0])


# ===== Start =====
if len(sys.argv) < 2:
    sys.exit("Usage: sudo python3 ids.py <interface>   or   python3 ids.py <file.pcap> <victim_ip>")

source = sys.argv[1]
print("IDS started. Press Ctrl+C to stop.")
if source.endswith(".pcap"):
    if len(sys.argv) > 2:
        my_ip = sys.argv[2]
    sniff(offline=source, prn=check_packet, store=False)
else:
    my_ip = get_if_addr(source)
    print(f"Watching traffic to {my_ip} on {source}")
    sniff(iface=source, prn=check_packet, store=False)
print("IDS stopped.")
