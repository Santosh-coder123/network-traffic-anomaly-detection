from flask import Flask, request, jsonify, render_template, Response, stream_with_context,  make_response
import pandas as pd, joblib, numpy as np
import requests
from collections import deque
import queue
import json
import time
import uuid
import io
import csv
from enum import Enum
import soc_assistant
import config
import analytics
import rule_engine

app = Flask(__name__)


# Load Model
try:
    pipeline = joblib.load(config.PIPELINE_PATH)
    MODEL_LOADED = True
except Exception as e:
    print(f"Warning: Model not loaded. {e}")
    MODEL_LOADED = False

SHODAN_API_KEY = config.SHODAN_API_KEY

# ---------------------------------------------------
# Core State: Bounded Memory & Event Queue
# ---------------------------------------------------
history_events = deque(maxlen=config.MAX_EVENTS) # Increased cap for production
event_queue = queue.Queue() # Thread-safe event bus

# ---------------------------------------------------
# Core Types (Strict Contracts)
# ---------------------------------------------------
class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

class Status(str, Enum):
    NORMAL = "NORMAL"
    ANOMALY = "ANOMALY"
    CHECK_RULES = "CHECK_RULES"

# ---------------------------------------------------
# Validation Layer (Defensive Defense)
# ---------------------------------------------------
def validate_schema(data):
    """
    Strict Schema Validation.
    Enforces types, ranges, and required fields.
    Returns: (is_valid: bool, error_message: str|None)
    """
    if not isinstance(data, dict):
        return False, "Input must be a JSON object"

    # Field Type Definitions
    # 0=src_ip, 1=dst_ip (str)
    # 2=protocol (str)
    # 3=src_port, 4=dst_port (int, 0-65535)
    # 5=packet_size (int/float, >=0)
    
    required = ["0", "1", "2", "3", "4", "5"]
    for field in required:
        if field not in data:
            return False, f"Missing required field: '{field}'"

    # Port Validation
    for port_field in ["3", "4"]:
        try:
            val = int(data[port_field])
            if not (0 <= val <= 65535):
                return False, f"Field '{port_field}' must be port 0-65535"
        except (ValueError, TypeError):
            return False, f"Field '{port_field}' must be an integer"

    # Packet Size Validation
    try:
        size = float(data["5"])
        if size < 0:
            return False, "Field '5' (packet_size) must be positive"
    except (ValueError, TypeError):
        return False, "Field '5' must be a number"

    return True, None

# ---------------------------------------------------
# Authoritative Logic (Centralized Reasoning)
# ---------------------------------------------------
def get_shodan_status(ip):
    """Auxiliary context, not core logic."""
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}"
        r = requests.get(url, timeout=2)
        if r.status_code == 200:
            data = r.json()
            return f"Known Host: {data.get('org', 'unknown')}"
    except:
        pass
    return "No Data"

def analyze_traffic(df, prediction):
    """
    The Single Source of Truth for semantic meaning.
    Combines model output with a deterministic severity ladder.

    Severity tiers (packet_size is the primary signal):
      LOW    — packet_size < 500  AND common destination port (80,443,53,8080,8443)
      MEDIUM — packet_size 500–2000 OR unusual port with normal frequency
      HIGH   — packet_size > 2000 OR repeated packets (count>100) OR known attack pattern
      NORMAL — model predicted normal AND no override rule fired
    """
    # ── 1. Extract Features Safely ────────────────────────────────────────────
    try:
        packet_size  = float(df["5"][0])
        src_port     = int(df["3"][0])
        dest_port    = int(df["4"][0])
        protocol     = str(df["2"][0]).upper() if "2" in df.columns else "UNKNOWN"
        packet_count = int(float(df["6"][0])) if "6" in df.columns else 0
    except Exception:
        packet_size, src_port, dest_port, protocol, packet_count = 0, 0, 0, "UNKNOWN", 0

    # ── 2. Fallback Sanity Check Rule ─────────────────────────────────────────
    # If packet_size < 1500 AND dst_port in {80, 443, 53} → classify as NORMAL.
    # This prevents common web/DNS traffic from being mislabelled by the model.
    _FALLBACK_SAFE_PORTS = {80, 443, 53}
    if packet_size < 1500 and dest_port in _FALLBACK_SAFE_PORTS:
        prediction = 1  # force NORMAL

    # ── 3. Base Classification (Model Output) ─────────────────────────────────
    status = Status.NORMAL
    if prediction == -1:
        status = Status.ANOMALY
    elif prediction is None:
        status = Status.CHECK_RULES

    if status == Status.NORMAL:
        return {
            "status":     Status.NORMAL.value,
            "severity":   Severity.LOW.value,
            "confidence": "HIGH",
            "reasoning":  ["Traffic matches normal baseline"],
        }

    # ── 4. Severity Classification ────────────────────────────────────────────
    # Constants
    COMMON_PORTS    = {80, 443, 53, 8080, 8443}          # well-known service ports
    ATTACK_PORTS    = {22, 23, 3389, 5900, 4444, 1337}   # SSH, Telnet, RDP, VNC, RAT
    LOW_SIZE_MAX    = 500     # bytes — clearly small packets
    MEDIUM_SIZE_MAX = 2000    # bytes — upper bound for MEDIUM
    HIGH_SIZE_MIN   = 2000    # bytes — packets above this are HIGH risk
    HIGH_COUNT_MIN  = 100     # repeated-packet threshold

    reasoning = []
    severity  = Severity.LOW   # default; escalate only on hard evidence

    # ────────────────────────────────────────────────────────────────────────
    # HIGH: definitive attack signals (packet_size is primary trigger)
    # ────────────────────────────────────────────────────────────────────────
    if packet_size > HIGH_SIZE_MIN:
        reasoning.append(
            f"Large packet — {int(packet_size):,}B exceeds high-risk threshold ({HIGH_SIZE_MIN:,}B)"
        )
        severity = Severity.HIGH

    if packet_count > HIGH_COUNT_MIN:
        reasoning.append(
            f"Repeated packets from same source — count {packet_count:,} exceeds threshold"
        )
        severity = Severity.HIGH

    # Known attack-pattern ports (requires repeated packets or large size to be HIGH)
    if dest_port in ATTACK_PORTS:
        port_labels = {
            22: "SSH", 23: "Telnet", 3389: "RDP/Remote Desktop",
            5900: "VNC", 4444: "Metasploit/RAT", 1337: "Backdoor/RAT"
        }
        label = port_labels.get(dest_port, f"known attack port {dest_port}")
        
        if packet_count > 10 or packet_size > HIGH_SIZE_MIN:
            reasoning.append(f"Possible attack pattern — {label} brute-force/exploit (port {dest_port})")
            severity = Severity.HIGH
        else:
            reasoning.append(f"Suspicious service access — {label} (port {dest_port})")
            if severity != Severity.HIGH:
                severity = Severity.MEDIUM

    # Oversized DNS or ICMP flood are always HIGH
    if dest_port == 53 and packet_size > 512:
        reasoning.append(f"DNS anomaly — packet {int(packet_size)}B exceeds DNS norm (512B)")
        severity = Severity.HIGH

    if protocol == "ICMP" and (packet_size > 1000 or packet_count > 50):
        reasoning.append("ICMP flood pattern — oversized or repeated ping packets")
        severity = Severity.HIGH

    # ────────────────────────────────────────────────────────────────────────
    # MEDIUM: suspicious but not confirmed attack
    # Only evaluated when not already HIGH
    # ────────────────────────────────────────────────────────────────────────
    if severity != Severity.HIGH:
        if LOW_SIZE_MAX <= packet_size <= MEDIUM_SIZE_MAX:
            reasoning.append(
                f"Suspicious packet size — {int(packet_size):,}B (medium range 500–2000B)"
            )
            severity = Severity.MEDIUM

        if dest_port not in COMMON_PORTS and dest_port > 1024:
            reasoning.append(
                f"Unusual destination port {dest_port} — not a standard service port"
            )
            severity = Severity.MEDIUM

        if protocol == "ICMP":
            reasoning.append("ICMP traffic — possible ping sweep or recon")
            severity = Severity.MEDIUM

    # ────────────────────────────────────────────────────────────────────────
    # LOW: model flagged but all features are benign
    # ────────────────────────────────────────────────────────────────────────
    if severity == Severity.LOW:
        if packet_size < LOW_SIZE_MAX and dest_port in COMMON_PORTS:
            reasoning.append(
                f"Minor anomaly — small packet ({int(packet_size)}B) on common port {dest_port}"
            )
        else:
            reasoning.append("Minor statistical deviation — low-confidence anomaly signal")

    return {
        "status":     Status.ANOMALY.value,
        "severity":   severity.value,
        "confidence": "HIGH" if severity == Severity.HIGH else "MEDIUM",
        "reasoning":  reasoning,
    }

@app.route("/")
def index():
    return render_template("index.html")

# ---------------------------------------------------
# Real-time Stream Endpoint (SSE)
# ---------------------------------------------------
@app.route("/events")
def events():
    def generate():
        while True:
            try:
                # Wait for event (blocking, efficient)
                # Timeout allows sending keepalive heartbeats
                event = event_queue.get(timeout=5) 
                yield f"data: {json.dumps(event)}\n\n"
            except queue.Empty:
                yield f"event: heartbeat\ndata: {{\"time\": \"{pd.Timestamp.utcnow().isoformat()}\"}}\n\n"
            except GeneratorExit:
                break
    
    return Response(stream_with_context(generate()), mimetype='text/event-stream')


@app.route("/events/<event_id>/annotate", methods=["POST"])
def annotate_event(event_id):
    try:
        data = request.get_json()
        note = data.get("note", "").strip()
        
        # Linear search in deque (efficient enough for <2000 items in memory)
        for event in history_events:
            if event["id"] == event_id:
                event["note"] = note
                # We do NOT re-push to SSE to avoid noise, 
                # but frontend can update locally or fetch fresh history.
                return jsonify({"status": "SUCCESS", "event": event})
        
        return jsonify({"error": "Event not found", "status": "ERROR"}), 404
    except Exception as e:
        return jsonify({"error": str(e), "status": "ERROR"}), 500

@app.route("/export")
def export_data():
    try:
        fmt = request.args.get("format", "csv")
        if fmt == "json":
             return jsonify(list(history_events))
        
        # CSV Export
        si = io.StringIO()
        cw = csv.writer(si)
        # Headers
        cw.writerow(["timestamp", "id", "status", "severity", "src_ip", "packet_size", "reasoning", "note"])
        
        for e in history_events:
            reason = "; ".join(e.get("reasoning", []))
            # Safe access to optional keys
            meta = e.get("metadata", {})
            cw.writerow([
                e.get("timestamp"),
                e.get("id"),
                e.get("status"),
                e.get("severity"),
                meta.get("src_ip"),
                meta.get("packet_size"),
                reason,
                e.get("note", "")
            ])
            
        output = make_response(si.getvalue())
        output.headers["Content-Disposition"] = "attachment; filename=anomaly_report.csv"
        output.headers["Content-type"] = "text/csv"
        return output
    except Exception as e:
         return jsonify({"error": str(e)}), 500


@app.route("/predict", methods=["POST"])
def predict():
    try:
        raw_data = request.get_json()
        
        # Determine if single item or list
        if isinstance(raw_data, list):
            # For simplicity in this demo, treat list input as "process first item" 
            # or replicate logic for all. 
            # Current frontend sends array of 1. Let's strict check.
            if len(raw_data) == 0:
                 return jsonify({"error": "Empty batch", "status": "ERROR"}), 400
            item = raw_data[0]
        else:
            item = raw_data

        # 1. Strict Validation
        is_valid, error = validate_schema(item)
        if not is_valid:
            return jsonify({"error": "Validation Failed", "details": error}), 400

        # 2. Pre-Prediction Rule Engine
        # Runs before the ML model to reduce false positives and catch obvious attacks.
        bypass_model, rule_result, flags = rule_engine.evaluate(item, list(history_events))

        if bypass_model and rule_result is not None:
            # Rule engine has a definitive answer — skip ML model entirely
            result = rule_result
        else:
            # 3. DataFrame Construction
            df = pd.DataFrame([item])
            df.columns = df.columns.astype(str)
            expected = [str(i) for i in range(41)]
            for col in expected:
                if col not in df.columns:
                    df[col] = 0
            df = df[expected]

            # 4. ML Inference
            if MODEL_LOADED:
                try:
                    pred = pipeline.predict(df)[0]
                except Exception as e:
                    print(f"Model Prediction Failed: {e}")
                    pred = None
            else:
                pred = None

            # 5. Post-Prediction Analysis
            result = analyze_traffic(df, pred)

            # 6. Augment with rule engine flags
            if flags:
                extra = rule_engine.flags_to_extra_reasoning(flags)
                if extra:
                    result["reasoning"] = result.get("reasoning", []) + extra
                # Optionally escalate severity based on flags
                result["severity"] = rule_engine.severity_from_flags(
                    flags, result.get("severity", "LOW")
                )
                result["rule_flags"] = list(flags.keys())

        # 7. AI Assistant Context
        ai_context = soc_assistant.analyze_event_context(item)
        result["ai_analysis"] = ai_context

        # 8. Metadata & Enqueue
        src_ip = item.get("0", "unknown")
        result["id"]        = str(uuid.uuid4())
        result["note"]      = ""
        result["timestamp"] = pd.Timestamp.utcnow().isoformat()
        result["metadata"]  = {
            "src_ip":      src_ip,
            "packet_size": float(item.get("5", 0)),
            "shodan":      get_shodan_status(src_ip)
        }

        history_events.append(result)
        event_queue.put(result)
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e), "status": "ERROR"}), 500

@app.route("/stats")
def stats():
    # Return list(deque) to serialize
    return jsonify(list(history_events))

@app.route("/health")
def health():
    return jsonify({
        "status": "UP", 
        "model_loaded": MODEL_LOADED,
        "events_buffered": len(history_events)
    })


@app.route("/dataset-stats")
def dataset_stats():
    """
    Analyse network_traffic.json and return summary statistics.
    Used by the dashboard to populate the Dataset Overview card.
    """
    import os
    try:
        path = config.NETWORK_TRAFFIC_PATH
        if not os.path.exists(path):
            return jsonify({"error": "network_traffic.json not found in data/", "available": False}), 404

        df = pd.read_json(path, dtype=False)

        total = len(df)

        # ── Label stats ────────────────────────────────────────────────────────
        label_col = None
        for col in ["label", "Label", "class", "Class"]:
            if col in df.columns:
                label_col = col
                break

        if label_col:
            label_counts = df[label_col].value_counts().to_dict()
            anomaly_keywords = ["anomaly", "attack", "malicious", "1", "-1"]
            anomaly_count = sum(
                v for k, v in label_counts.items()
                if any(kw in str(k).lower() for kw in anomaly_keywords)
            )
            normal_count = total - anomaly_count
        else:
            anomaly_count = 0
            normal_count = total
            label_counts = {}

        # ── Protocol breakdown ─────────────────────────────────────────────────
        protocol_dist = {}
        if "protocol" in df.columns:
            protocol_dist = df["protocol"].value_counts().head(5).to_dict()

        # ── Traffic volume ─────────────────────────────────────────────────────
        total_bytes = 0
        avg_bytes   = 0
        if "bytes" in df.columns:
            total_bytes = int(df["bytes"].sum())
            avg_bytes   = round(float(df["bytes"].mean()), 2)

        # ── Top source IPs ─────────────────────────────────────────────────────
        top_src_ips = {}
        if "src_ip" in df.columns:
            top_src_ips = df["src_ip"].value_counts().head(5).to_dict()

        # ── Time range ────────────────────────────────────────────────────────
        time_range = {}
        if "timestamp" in df.columns:
            ts = pd.to_datetime(df["timestamp"], errors="coerce").dropna()
            if not ts.empty:
                time_range = {
                    "from": ts.min().isoformat(),
                    "to":   ts.max().isoformat()
                }

        return jsonify({
            "available": True,
            "total_records":   total,
            "normal_count":    normal_count,
            "anomaly_count":   anomaly_count,
            "anomaly_rate":    round(anomaly_count / total * 100, 1) if total else 0,
            "total_bytes":     total_bytes,
            "avg_bytes":       avg_bytes,
            "protocol_dist":   protocol_dist,
            "top_src_ips":     top_src_ips,
            "time_range":      time_range,
            "columns":         list(df.columns),
        })

    except Exception as e:
        return jsonify({"error": str(e), "available": False}), 500


# ---------------------------------------------------
# Feature: Analyze Full Dataset (ML Predictions)
# ---------------------------------------------------
@app.route("/analyze-dataset")
def analyze_dataset():
    """
    Loads the full network_traffic.json, runs ML predictions on every record
    using pipeline.pkl, and returns comprehensive statistics.
    This is a slow endpoint (~2-5s for 5000 records) — call on demand only.
    """
    import anomaly_detection as ad
    result = ad.analyze_full_dataset()
    if not result.get("available", False):
        return jsonify(result), 503
    return jsonify(result)


# ---------------------------------------------------
# Feature: Session Summary Stats
# ---------------------------------------------------
@app.route("/session-stats")
def session_stats():
    """Returns live session counters from the in-memory event history."""
    summary = analytics.get_session_summary(list(history_events))
    timeline = analytics.get_severity_timeline(list(history_events))
    return jsonify({"summary": summary, "timeline": timeline})


# ---------------------------------------------------
# Feature: Batch Predict from Dataset
# ---------------------------------------------------
@app.route("/batch-predict")
def batch_predict():
    """Runs the model on up to 500 rows from network_traffic.json."""
    if not MODEL_LOADED:
        return jsonify({"error": "Model not loaded", "available": False}), 503
    result = analytics.batch_predict_dataset(
        path=config.NETWORK_TRAFFIC_PATH,
        pipeline=pipeline,
        n=500
    )
    return jsonify(result)


# ---------------------------------------------------
# Feature: IP Threat Intelligence Lookup
# ---------------------------------------------------
@app.route("/ip-lookup")
def ip_lookup():
    """Returns a threat profile for a given IP from in-memory session history."""
    import ipaddress
    ip = request.args.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "No IP provided"}), 400

    # Check if private/reserved
    try:
        addr = ipaddress.ip_address(ip)
        is_private   = addr.is_private
        is_loopback  = addr.is_loopback
        is_multicast = addr.is_multicast
        ip_type = "Private/Internal" if is_private else ("Loopback" if is_loopback else "Public")
    except ValueError:
        return jsonify({"error": f"Invalid IP address: {ip}"}), 400

    # Scan session history for this IP
    events_from_ip = [e for e in history_events if e.get("metadata", {}).get("src_ip") == ip]
    total_seen     = len(events_from_ip)
    anomaly_count  = sum(1 for e in events_from_ip if e.get("status") == "ANOMALY")
    normal_count   = total_seen - anomaly_count

    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for e in events_from_ip:
        sev = (e.get("severity") or "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    last_seen = events_from_ip[-1].get("timestamp", "") if events_from_ip else ""
    first_seen = events_from_ip[0].get("timestamp", "") if events_from_ip else ""

    # Simple risk score: 0-100
    risk_score = 0
    if total_seen > 0:
        risk_score = min(100, int(
            (anomaly_count / total_seen * 60)
            + (severity_counts["HIGH"] * 5)
            + (severity_counts["MEDIUM"] * 2)
            + (min(total_seen, 10) * 2)
        ))

    threat_level = "NONE"
    if risk_score >= 70:   threat_level = "HIGH"
    elif risk_score >= 40: threat_level = "MEDIUM"
    elif risk_score >= 10: threat_level = "LOW"

    return jsonify({
        "ip":              ip,
        "ip_type":         ip_type,
        "total_seen":      total_seen,
        "anomaly_count":   anomaly_count,
        "normal_count":    normal_count,
        "severity_counts": severity_counts,
        "risk_score":      risk_score,
        "threat_level":    threat_level,
        "first_seen":      first_seen,
        "last_seen":       last_seen,
    })


# ---------------------------------------------------
# Feature: Hourly Anomaly Heatmap
# ---------------------------------------------------
@app.route("/hourly-heatmap")
def hourly_heatmap():
    """Groups anomaly events by hour-of-day (0-23) from in-memory history."""
    counts = {str(h): 0 for h in range(24)}
    for e in history_events:
        if e.get("status") != "ANOMALY":
            continue
        ts = e.get("timestamp", "")
        try:
            hour = pd.Timestamp(ts).hour
            counts[str(hour)] += 1
        except Exception:
            pass
    return jsonify({"hours": counts, "total_anomalies": sum(counts.values())})

# ---------------------------------------------------
# Feature: Dataset Analytics (from JSON labels)
# ---------------------------------------------------
@app.route("/analytics")
def dataset_analytics():
    """Computes exact dataset analytics based on ground-truth labels."""
    try:
        df = pd.read_json(config.NETWORK_TRAFFIC_PATH)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # 1. Protocol Distribution
    proto_dist = df["protocol"].value_counts().to_dict()

    # Determine label column
    label_col = "label" if "label" in df.columns else "attack_type" if "attack_type" in df.columns else None

    # 2. Top attacking source IPs (label isn't normal)
    if label_col:
        is_normal = df[label_col].astype(str).str.lower().str.contains("normal")
        attacks = df[~is_normal]
        top_attackers = attacks["src_ip"].value_counts().head(5).to_dict()
    else:
        attacks = pd.DataFrame()
        top_attackers = {}

    # 3. Traffic volume over time (bytes per minute)
    # Convert timestamp to datetime and group by minute
    df["dt"] = pd.to_datetime(df["timestamp"])
    bytes_col = "bytes" if "bytes" in df.columns else "packet_size"
    volume = df.groupby(df["dt"].dt.floor("Min"))[bytes_col].sum()
    volume_time = {k.strftime("%H:%M"): int(v) for k, v in volume.items()}

    # 4. Attack Severity Classification
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    attack_patterns = {}
    if label_col:
        attack_counts = attacks[label_col].value_counts()
        attack_patterns = attack_counts.head(10).to_dict()
        for lbl, count in attack_counts.items():
            lbl = str(lbl).lower()
            if any(x in lbl for x in ["ddos", "bruteforce", "flood"]):
                severity_counts["HIGH"] += count
            elif "scan" in lbl:
                severity_counts["MEDIUM"] += count
            else:
                severity_counts["LOW"] += count

    return jsonify({
        "protocols": proto_dist,
        "top_attackers": top_attackers,
        "volume_time": volume_time,
        "severity": severity_counts,
        "attack_patterns": attack_patterns
    })


if __name__ == "__main__":
    app.run(debug=True)
