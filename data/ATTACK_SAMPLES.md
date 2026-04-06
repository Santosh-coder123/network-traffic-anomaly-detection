# Attack Simulation Samples

Paste the `payload` arrays directly into the **"Test a JSON Sample"** textarea on the dashboard and click **"Send to /predict"**.

Field mapping: `0`=src_ip · `1`=dest_ip · `2`=protocol · `3`=src_port · `4`=dest_port · `5`=packet_size

---

## 1. Normal Web Browsing — Expected: `NORMAL / LOW`

Standard HTTPS session. Small packet, port 443, TCP.

```json
[
  {
    "0": "192.168.1.45",
    "1": "93.184.216.34",
    "2": "TCP",
    "3": 54320,
    "4": 443,
    "5": 850
  }
]
```

**Why LOW:** Port 443 + TCP + 850B packet → passes the Normal Traffic Guard. ✅

---

## 2. DDoS Attack Simulation — Expected: `ANOMALY / HIGH`

UDP flood with a 65KB packet and 9,500 packet count targeting port 80.

```json
[
  {
    "0": "198.51.100.1",
    "1": "10.0.0.5",
    "2": "UDP",
    "3": 0,
    "4": 80,
    "5": 65000,
    "6": 9500,
    "7": 0.001
  }
]
```

**Why HIGH:** `packet_size > 50KB` + `packet_count > 5000` → hard HIGH triggers. 🚨

---

## 3. Port Scanning Attack — Expected: `ANOMALY / MEDIUM`

TCP SYN scan targeting non-standard port 8888. Tiny 44B packet (SYN has no payload).

```json
[
  {
    "0": "203.0.113.77",
    "1": "192.168.1.1",
    "2": "TCP",
    "3": 41337,
    "4": 8888,
    "5": 44
  }
]
```

**Why MEDIUM:** Port 8888 is not in safe set + dest_port > 1024 → MEDIUM trigger. ⚠️

---

## 4. Botnet C2 Communication — Expected: `ANOMALY / MEDIUM`

Bot beaconing to a C2 server on port 4444 (Metasploit default). Regular 128B beacons.

```json
[
  {
    "0": "192.168.2.100",
    "1": "185.220.101.45",
    "2": "TCP",
    "3": 52800,
    "4": 4444,
    "5": 128
  }
]
```

**Why MEDIUM:** Port 4444 is an well-known malware port, not in safe set, > 1024. ⚠️

---

## 5. Data Exfiltration (DNS Tunnelling) — Expected: `ANOMALY / HIGH`

Oversized DNS UDP packet (48KB) — classic DNS tunnelling pattern to exfiltrate data.

```json
[
  {
    "0": "10.10.0.22",
    "1": "8.8.8.8",
    "2": "UDP",
    "3": 54001,
    "4": 53,
    "5": 48000
  }
]
```

**Why HIGH:** `dst_port == 53` and `packet_size > 30KB` → DNS amplification/tunnelling HIGH trigger. 🚨

---

## Quick Reference Table

| # | Scenario | Protocol | Dest Port | Packet Size | Expected |
|---|---|---|---|---|---|
| 1 | Normal HTTPS | TCP | 443 | 850B | 🟢 NORMAL/LOW |
| 2 | DDoS UDP Flood | UDP | 80 | 65,000B | 🔴 HIGH |
| 3 | Port Scan | TCP | 8888 | 44B | 🟡 MEDIUM |
| 4 | Botnet C2 | TCP | 4444 | 128B | 🟡 MEDIUM |
| 5 | DNS Exfiltration | UDP | 53 | 48,000B | 🔴 HIGH |

> All samples are stored in [`data/attack_samples.json`](./attack_samples.json) for programmatic use.
