# CYS 502 – Project 3: Simple Real-Time IDS

A small Python + Scapy intrusion detection system. It watches traffic arriving at the victim machine and raises alerts for:

| Detection | Rule (default) |
|---|---|
| Port scan | One IP tries **15+ different ports within 5 s** |
| Stealth scan | TCP packet with **NULL**, **FIN-only** or **XMAS** (FIN+PSH+URG) flags |
| SSH brute force | One IP opens **10+ SSH connections within 30 s** |

---

## 0. What's in this folder

| File | What it is |
|---|---|
| `ids.py` | **The IDS.** Watches live traffic and prints + saves an alert when it sees an attack. |
| `threshold_test.py` | **Helper for the threshold experiment.** Replays the traffic recording with port-scan thresholds of 5, 15 and 50 and saves a results table. |
| `README.md` | This guide. |
| `.gitignore` | Tells GitHub not to upload test output. Ignore it. |

**Files that get created during testing (not in this folder at the start):**

| File | Created by | What it is |
|---|---|---|
| `alerts.csv` | `ids.py`, automatically | Every alert: time, alert type, attacker IP, details, latency |
| `all_tests.pcap` | `tcpdump` (section 3) | A recording of all network traffic during testing |
| `threshold_results.txt` | `threshold_test.py` (section 6) | The threshold experiment table |

---

## 1. Lab setup

| VM | Role | What it needs |
|---|---|---|
| **Ubuntu** | Victim + IDS | Python 3 (already installed), Scapy, OpenSSH server, tcpdump |
| **Kali** | Attacker | nmap, hydra (already installed on Kali) |

- Put **both VMs on the same Host-only network** (VirtualBox: *Settings → Network → Adapter 2 → Host-only Adapter*).
- Check they can reach each other: `ping <other VM's IP>`.
- Write down both IPs (`ip a` on each VM). You'll need them later.

## 2. Install on the Ubuntu VM (one time)

```bash
sudo apt update
sudo apt install -y python3-scapy openssh-server tcpdump git
sudo systemctl enable --now ssh

# a test account for the brute-force attack
sudo adduser test          # give it a weak password, e.g. sunshine
```

Get the project folder (both `ids.py` and `threshold_test.py`):
```bash
git clone <repo-link> cys502-ids
cd cys502-ids
```
(Or download the repo as a ZIP from GitHub and unzip it.)

Find the **interface name** of the host-only adapter:
```bash
ip a        # look for the 192.168.56.x address, e.g. interface "enp0s8"
```

## 3. Start recording + start the IDS

Open **two terminals** on Ubuntu, both inside the `cys502-ids` folder.

Terminal 1 – record all traffic (start this **before** the first test):
```bash
sudo tcpdump -i enp0s8 -w all_tests.pcap
```

Terminal 2 – run the IDS:
```bash
sudo python3 ids.py enp0s8
```
Leave both running for all the tests. Press **Ctrl+C** in each to stop them at the end.

## 4. Test commands (run from Kali)

Replace `VICTIM` with the Ubuntu IP. Wait ~15 s between runs.

| ID | Test | Command | Runs | Expected |
|---|---|---|---|---|
| T1 | SYN scan | `sudo nmap -sS VICTIM` | 3 | Port scan alert |
| T2 | Connect scan | `nmap -sT VICTIM` | 3 | Port scan alert |
| T3 | XMAS scan | `sudo nmap -sX VICTIM` | 3 | XMAS scan alert |
| T4 | SSH brute force | `hydra -l test -P small_list.txt -t 4 ssh://VICTIM` | 3 | SSH brute force alert |
| T6 | Small scan (20 ports) | `sudo nmap -sS -p 1-20 VICTIM` | 3 | Port scan alert |
| B1 | Normal web use (on Ubuntu) | `wget https://example.com` and `sudo apt update` | 3 | No alert |
| B2 | Normal SSH login (from Kali) | `ssh test@VICTIM`, type the password wrong once, then right | 3 | No alert |
| B3 | Ping (from Kali) | `ping -c 5 VICTIM` | 3 | No alert |
| T5 | Slow scan | `sudo nmap -sS -T1 -p 1-20 VICTIM` (slow, ~5 min) | 1 | **Missed** (expected – discussed in report) |

Make the password list on Kali first:
```bash
sudo gunzip /usr/share/wordlists/rockyou.txt.gz     # only the first time
head -n 100 /usr/share/wordlists/rockyou.txt > small_list.txt
echo sunshine >> small_list.txt                      # so hydra eventually succeeds
```

**For every run:**
- Take a screenshot showing the Kali command and the IDS terminal together. Name it by test and run, e.g. `T1_run1.png`.
- Add a line to a test log (a simple text file): time, test ID, run number, alert or no alert.

**Also:** screen-record one run each of T1, T3 and T4 (for the presentation).

## 5. Output: `alerts.csv`

Columns: `time, alert, attacker_ip, details, latency_s`.

- `latency_s` = seconds from the first suspicious packet to the alert. Use the **first** alert of each run as that run's detection latency.

## 6. Threshold experiment (after all tests)

Stop tcpdump and the IDS (Ctrl+C), then in the `cys502-ids` folder run:
```bash
python3 threshold_test.py all_tests.pcap <Ubuntu IP> <Kali IP>
```
It replays the recording with port-scan thresholds of 5, 15 and 50, prints a table, and saves it to `threshold_results.txt`. No need to edit any code.

## 7. Hand-over folder

Put everything in one shared folder called `CYS502_tests`:

- `alerts.csv`
- `all_tests.pcap`
- `threshold_results.txt`
- the test log
- all screenshots
- the screen recordings

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` / `Operation not permitted` | Live mode and tcpdump need `sudo` |
| No alerts at all | Wrong interface: check `ip a`, use the host-only one |
| `No module named scapy` | `sudo apt install python3-scapy` |
| Hydra doesn't trigger an alert | Use a bigger list (`head -n 300`) or lower `SSH_ATTEMPTS` at the top of `ids.py` |
| Hydra says "connection refused" | `sudo systemctl start ssh` on Ubuntu |
| `threshold_test.py` shows all zeros | Check the IP order: Ubuntu IP first, then Kali IP |

## References
- Scapy – https://scapy.net
- Nmap – https://nmap.org
- THC Hydra – https://github.com/vanhauser-thc/thc-hydra
