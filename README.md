# CYS 502 – Project 3: Simple Real-Time IDS

A small Python + Scapy intrusion detection system. It watches traffic arriving at the victim machine and raises alerts for:

| Detection | Rule (default) |
|---|---|
| Port scan | One IP tries **15+ different ports within 5 s** |
| Stealth scan | TCP packet with **NULL**, **FIN-only** or **XMAS** (FIN+PSH+URG) flags |
| SSH brute force | One IP opens **10+ SSH connections within 30 s** |

Alerts are printed in the terminal and saved to `alerts.csv`.

---

## 1. Lab setup

| VM | Role | What it needs |
|---|---|---|
| **Ubuntu** | Victim + IDS | Python 3 (already installed), Scapy, OpenSSH server, tcpdump |
| **Kali** | Attacker | nmap, hydra (already installed on Kali) |

- Put **both VMs on the same Host-only network** (VirtualBox: *Settings → Network → Adapter 2 → Host-only Adapter*).
- Check they can reach each other: `ping <other VM's IP>`.

## 2. Install on the Ubuntu VM (one time)

```bash
sudo apt update
sudo apt install -y python3-scapy openssh-server tcpdump
sudo systemctl enable --now ssh

# a test account for the brute-force attack
sudo adduser test          # give it a weak password, e.g. sunshine
```

Copy the `ids.py` file to the VM (GitHub, USB, or shared folder).

Find the **interface name** of the host-only adapter:
```bash
ip a        # look for the 192.168.56.x address, e.g. interface "enp0s8"
```

## 3. Run the IDS

```bash
sudo python3 ids.py enp0s8
```
Leave it running in its own terminal. Press **Ctrl+C** to stop.

## 4. Test commands (run from Kali)

Replace `VICTIM` with the Ubuntu IP. Run each test **3 times**, and wait ~15 s between tests.

| ID | Test | Command | Expected |
|---|---|---|---|
| T1 | SYN scan | `sudo nmap -sS VICTIM` | Port scan alert |
| T2 | Connect scan | `nmap -sT VICTIM` | Port scan alert |
| T3 | XMAS scan | `sudo nmap -sX VICTIM` | XMAS scan alert |
| T4 | SSH brute force | `hydra -l test -P small_list.txt -t 4 ssh://VICTIM` | SSH brute force alert |
| T5 | Slow scan | `sudo nmap -sS -T1 -p 1-20 VICTIM` (slow, ~5 min) | **Missed** (expected – discuss in report) |
| T6 | Small scan (20 ports) | `sudo nmap -sS -p 1-20 VICTIM` | Port scan alert |
| B1 | Normal web use (on Ubuntu) | `wget https://example.com` and `sudo apt update` | No alert |
| B2 | Normal SSH login (from Kali) | `ssh test@VICTIM`, type the password wrong once, then right | No alert |
| B3 | Ping (from Kali) | `ping -c 5 VICTIM` | No alert |

Make the password list on Kali:
```bash
sudo gunzip /usr/share/wordlists/rockyou.txt.gz     # only the first time
head -n 100 /usr/share/wordlists/rockyou.txt > small_list.txt
echo sunshine >> small_list.txt                      # so hydra eventually succeeds
```

**For each test, screenshot:** the Kali command + the IDS terminal showing the alert (or no alert).

## 5. Output file

`alerts.csv` has the columns `time, alert, attacker_ip, details, latency_s`.

- `latency_s` = seconds from the first suspicious packet to the alert. Use the **first** alert of each test as that test's detection latency.
- Delete `alerts.csv` before a fresh test round if you want clean results.

## 6. Threshold experiment (record once, replay many times)

While testing, record all traffic on Ubuntu (in a separate terminal):
```bash
sudo tcpdump -i enp0s8 -w all_tests.pcap
```

Afterwards, run the helper script with the capture, the Ubuntu IP and the Kali IP:
```bash
python3 threshold_test.py all_tests.pcap 192.168.56.20 192.168.56.10
```
It replays the capture with port-scan thresholds of 5, 15 and 50 and prints a ready-made results table. No need to edit `ids.py`.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` / `Operation not permitted` | Live mode needs `sudo` |
| No alerts at all | Wrong interface: check `ip a`, use the host-only one |
| `No module named scapy` | `sudo apt install python3-scapy` |
| Hydra doesn't trigger an alert | Use a bigger list (`head -n 300`) or lower `SSH_ATTEMPTS` at the top of `ids.py` |
| Hydra says "connection refused" | `sudo systemctl start ssh` on Ubuntu |

## References
- Scapy – https://scapy.net
- Nmap – https://nmap.org
- THC Hydra – https://github.com/vanhauser-thc/thc-hydra
