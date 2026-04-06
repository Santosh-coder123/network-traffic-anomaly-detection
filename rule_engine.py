"""
rule_engine.py
──────────────
Lightweight pre-prediction rule engine for network traffic anomaly detection.

Runs BEFORE the ML model to:
  1. Fast-path clearly NORMAL traffic → reduce false positives
  2. Fast-path clearly HIGH-risk traffic → catch obvious attacks instantly
  3. Detect scanning patterns     (same src_ip → varied dest_ports)
  4. Detect repeat offenders      (same src_ip seen many times)
  5. Detect packet size spikes    (vs rolling average in history)
  6. Detect unusual dest ports

Architecture:
  validate_schema → [rule_engine] → ML model → analyze_traffic → response

Returns a tuple:
  (bypass_model: bool, result: dict | None, flags: dict)

  bypass_model=True  → skip model, use result directly
  bypass_model=False → pass to model as normal; flags attached to context
"""

from collections import Counter, defaultdict
from typing import Tuple, Optional


# ─── Constants ────────────────────────────────────────────────────────────────

# Ports that are inherently safe under normal conditions
SAFE_PORTS = {20, 21, 22, 25, 53, 80, 110, 143, 443, 465,
              587, 993, 995, 8080, 8443, 3306, 5432}

# Core 3 ports the user guarantees as always-NORMAL when other conditions hold
# These bypass the ML model entirely — no false positives possible.
GUARANTEED_NORMAL_PORTS = {80, 443, 53}

# Well-known malware / C2 ports that trigger immediate HIGH
MALWARE_PORTS = {
    4444,   # Metasploit default shell
    1337,   # Common hacker port
    31337,  # Back Orifice
    6666, 6667, 6668, 6669,  # IRC botnet C2
    9001, 9030,              # Tor
    12345, 27374,            # NetBus / Sub7 RAT
    5555,                    # Android ADB exploit
}

SAFE_PROTOCOLS = {"TCP", "UDP"}

# Thresholds
MTU              = 1500     # Standard Ethernet MTU (bytes)
LARGE_PACKET     = 10_000   # Suspicious large (bytes)
EXTREME_PACKET   = 50_000   # Certainly anomalous (bytes)
SPIKE_MULTIPLIER = 3.0      # packet_size > avg * this → size spike
MIN_HISTORY_AVG  = 10       # Minimum events before spike detection kicks in
SCAN_THRESHOLD   = 5        # Unique dest_ports from one src_ip = scanner
REPEAT_THRESHOLD = 10       # Same src_ip seen this many times = repeat offender


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _extract(item: dict) -> dict:
    """Safe extraction of typed fields from raw input dict."""
    try:
        packet_size  = float(item.get("5", 0))
        src_port     = int(float(item.get("3", 0)))
        dest_port    = int(float(item.get("4", 0)))
        protocol     = str(item.get("2", "UNKNOWN")).upper()
        src_ip       = str(item.get("0", "unknown"))
        packet_count = int(float(item.get("6", 0)))
    except Exception:
        packet_size, src_port, dest_port = 0, 0, 0
        protocol, src_ip, packet_count   = "UNKNOWN", "unknown", 0
    return dict(
        packet_size=packet_size,
        src_port=src_port,
        dest_port=dest_port,
        protocol=protocol,
        src_ip=src_ip,
        packet_count=packet_count,
    )


def _rolling_avg_packet_size(history: list) -> float:
    """Compute the rolling average packet_size from recent history."""
    sizes = [
        e.get("metadata", {}).get("packet_size", 0)
        for e in history
        if e.get("metadata", {}).get("packet_size", 0) > 0
    ]
    return sum(sizes) / len(sizes) if sizes else 0.0


def _ip_stats(src_ip: str, history: list) -> dict:
    """
    Compute per-IP stats from bounded history deque.
    Returns: { seen_count, unique_dest_ports, all_anomalies }
    """
    seen_count    = 0
    dest_ports    = set()
    anomaly_count = 0

    for e in history:
        meta = e.get("metadata", {})
        if meta.get("src_ip") == src_ip:
            seen_count += 1
            if e.get("status") == "ANOMALY":
                anomaly_count += 1
        # Track dest_port from the raw event where available
        for key in ("dest_port", "4"):
            if key in e:
                try:
                    dest_ports.add(int(e[key]))
                except Exception:
                    pass

    return {
        "seen_count":    seen_count,
        "unique_ports":  len(dest_ports),
        "anomaly_count": anomaly_count,
    }


# ─── Main Entry Point ─────────────────────────────────────────────────────────

def evaluate(item: dict, history: list) -> Tuple[bool, Optional[dict], dict]:
    """
    Evaluate a single traffic record against all rules.

    Args:
        item:    Raw input dict (fields "0"–"5" etc.)
        history: list(history_events deque) — bounded in-memory event log

    Returns:
        (bypass_model, result_or_None, flags)

        bypass_model: if True, result should be returned directly (skip ML model)
        result:       pre-built result dict when bypassing, else None
        flags:        dict of detected signals added to the ML result's context
    """
    f     = _extract(item)
    flags = {}

    packet_size  = f["packet_size"]
    dest_port    = f["dest_port"]
    src_port     = f["src_port"]
    protocol     = f["protocol"]
    src_ip       = f["src_ip"]
    packet_count = f["packet_count"]

    # ── Rule 1a: Guaranteed NORMAL fast-path — user-specified conditions ─────────
    # Per spec: port 80/443/53 + TCP/UDP + packet_size < 1500 + moderate count
    # → ALWAYS Normal/Low regardless of what the ML model would say.
    is_guaranteed_normal = (
        dest_port    in GUARANTEED_NORMAL_PORTS
        and protocol in SAFE_PROTOCOLS
        and packet_size  < MTU                           # < 1500 bytes
        and (packet_count == 0 or packet_count <= 1000)  # moderate count
        and src_ip not in _get_flagged_ips(history)      # not a repeat offender
    )
    if is_guaranteed_normal:
        return True, {
            "status":     "NORMAL",
            "severity":   "LOW",
            "confidence": "HIGH",
            "reasoning":  [
                f"Guaranteed normal: port {dest_port} ({protocol}), "
                f"{int(packet_size)}B packet — within all safe thresholds",
            ],
            "_rule": "GUARANTEED_NORMAL",
        }, {}

    # ── Rule 1: Broader normal fast-path (other safe ports, safe profile) ────────
    # Avoids false positives for HTTP alternative ports, mail, database traffic.
    is_safe = (
        dest_port    in SAFE_PORTS
        and protocol in SAFE_PROTOCOLS
        and packet_size  < MTU
        and (packet_count == 0 or packet_count <= 500)
        and src_ip not in _get_flagged_ips(history)
    )
    if is_safe:
        return True, {
            "status":     "NORMAL",
            "severity":   "LOW",
            "confidence": "HIGH",
            "reasoning":  [
                "Pre-prediction rule: all features within normal bounds",
                f"Port {dest_port}, {protocol}, {int(packet_size)}B packet — whitelisted fast-path",
            ],
            "_rule": "SAFE_FAST_PATH",
        }, {}

    # ── Rule 2: Known Malware Port (HIGH, bypass model) ───────────────────────
    if dest_port in MALWARE_PORTS:
        flags["malware_port"] = dest_port
        return True, {
            "status":     "ANOMALY",
            "severity":   "HIGH",
            "confidence": "HIGH",
            "reasoning":  [
                "DDoS patterns — dest port is a known malware/C2 port",
                f"Port {dest_port} flagged by pre-prediction blacklist rule",
            ],
            "_rule": "MALWARE_PORT",
        }, flags

    # ── Rule 3: Extreme Packet Size (HIGH, bypass model) ─────────────────────
    if packet_size > EXTREME_PACKET:
        flags["extreme_packet"] = int(packet_size)
        return True, {
            "status":     "ANOMALY",
            "severity":   "HIGH",
            "confidence": "HIGH",
            "reasoning":  [
                "Large packet floods — extreme size far exceeds MTU",
                f"Packet size: {int(packet_size / 1024)}KB — immediate HIGH classification",
            ],
            "_rule": "EXTREME_PACKET",
        }, flags

    # ── Rule 4: DNS Tunnelling / Amplification ────────────────────────────────
    if dest_port == 53 and packet_size > 30_000:
        flags["dns_tunnel"] = int(packet_size)
        return True, {
            "status":     "ANOMALY",
            "severity":   "HIGH",
            "confidence": "HIGH",
            "reasoning":  [
                "DDoS patterns — possible DNS amplification or tunnelling",
                f"DNS packet ({int(packet_size)}B) far exceeds normal DNS max",
            ],
            "_rule": "DNS_TUNNEL",
        }, flags

    # ─── Below: rules that annotate flags but do NOT bypass the model ─────────
    # The ML model still runs; flags are returned in context for analyze_traffic.

    # ── Rule 5: Packet Size Spike Detection ───────────────────────────────────
    if len(history) >= MIN_HISTORY_AVG:
        avg = _rolling_avg_packet_size(history)
        if avg > 0 and packet_size > avg * SPIKE_MULTIPLIER and packet_size > MTU:
            flags["packet_spike"] = {
                "current": int(packet_size),
                "avg":     round(avg, 1),
                "ratio":   round(packet_size / avg, 1),
            }

    # ── Rule 6: Port Scanning Detection ──────────────────────────────────────
    # Same src_ip seen hitting many different dest_ports recently
    ip_hist = _ip_stats(src_ip, history)
    if ip_hist["unique_ports"] >= SCAN_THRESHOLD:
        flags["port_scan"] = {
            "src_ip":       src_ip,
            "unique_ports": ip_hist["unique_ports"],
        }

    # ── Rule 7: Repeat Offender Detection ────────────────────────────────────
    if ip_hist["seen_count"] >= REPEAT_THRESHOLD:
        flags["repeat_offender"] = {
            "src_ip":       src_ip,
            "seen_count":   ip_hist["seen_count"],
            "anomaly_count": ip_hist["anomaly_count"],
        }

    # ── Rule 8: Unusual Destination Port ─────────────────────────────────────
    if (
        dest_port not in SAFE_PORTS
        and dest_port not in MALWARE_PORTS
        and dest_port > 1024
        and dest_port < 49152  # registered port range — not ephemeral
    ):
        flags["unusual_port"] = dest_port

    # ── Rule 9: Large Packet Flag (suspicion, not bypass) ─────────────────────
    if LARGE_PACKET < packet_size <= EXTREME_PACKET:
        flags["large_packet"] = int(packet_size)

    # ── Rule 10: ICMP Flag ────────────────────────────────────────────────────
    if protocol == "ICMP":
        flags["icmp"] = True

    return False, None, flags


# ── Internal Helpers ──────────────────────────────────────────────────────────

def _get_flagged_ips(history: list) -> set:
    """
    Returns the set of src_ips that have been flagged as ANOMALY
    more than REPEAT_THRESHOLD times in recent history.
    Cached inline — cheap for ≤2000 events.
    """
    counts: Counter = Counter()
    for e in history:
        if e.get("status") == "ANOMALY":
            ip = e.get("metadata", {}).get("src_ip", "")
            if ip:
                counts[ip] += 1
    return {ip for ip, n in counts.items() if n >= REPEAT_THRESHOLD}


def flags_to_extra_reasoning(flags: dict) -> list:
    """
    Convert rule engine flags dict into human-readable reasoning strings.
    These are appended to the ML result's reasoning list.
    """
    lines = []
    if "packet_spike" in flags:
        s = flags["packet_spike"]
        lines.append(
            f"Small packet spikes — {s['current']}B is {s['ratio']}× the session average"
        )
    if "port_scan" in flags:
        s = flags["port_scan"]
        lines.append(
            f"Unusual ports — scanning pattern: {s['src_ip']} probed {s['unique_ports']} ports"
        )
    if "repeat_offender" in flags:
        s = flags["repeat_offender"]
        lines.append(
            f"Repeated attacks — {s['src_ip']} seen {s['seen_count']}× "
            f"({s['anomaly_count']} prior anomalies)"
        )
    if "unusual_port" in flags:
        lines.append(f"Unusual ports — suspicious registered dest port {flags['unusual_port']}")
    if "large_packet" in flags:
        lines.append(f"Suspicious packet sizes — {flags['large_packet']}B (>{LARGE_PACKET}B)")
    if "icmp" in flags:
        lines.append("Minor anomalies — ICMP protocol detected, possible ping sweep")
    return lines


def severity_from_flags(flags: dict, base_severity: str) -> str:
    """
    Optionally escalate severity based on rule flags.
    Never downgrades below the ML model's base severity.

    Escalation requires CONCRETE evidence, not just an unusual port alone:
      MEDIUM: packet_spike OR (unusual_port + large_packet together) OR port_scan
      HIGH:   repeat offender with ≥5 prior anomalies, or any HIGH flag already set
    """
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    current = order.get(base_severity, 0)

    # HIGH escalation — repeat offender with real history
    if flags.get("repeat_offender", {}).get("anomaly_count", 0) >= 5:
        current = max(current, order["HIGH"])

    # MEDIUM escalation — needs 2+ signals or a high-confidence single signal
    medium_signals = sum([
        "packet_spike"   in flags,   # size spike vs rolling average
        "port_scan"      in flags,   # multi-port probing
        # unusual_port + large_packet together is suspicious; alone is not
        ("unusual_port" in flags and "large_packet" in flags),
        ("repeat_offender" in flags and
         flags["repeat_offender"].get("anomaly_count", 0) >= 2),
    ])
    if medium_signals >= 1:
        current = max(current, order["MEDIUM"])

    reverse = {v: k for k, v in order.items()}
    return reverse[current]
