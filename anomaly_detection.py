"""
anomaly_detection.py
────────────────────
Handles dataset loading and anomaly detection inference.
Import this module from app.py rather than duplicating logic there.

Root cause fix (2026-03-11)
───────────────────────────
pipeline.pkl was trained on KDD Cup 1999 data whose 41 columns are
numeric-indexed and semantically *different* from the friendly column
names in network_traffic.json.  The old code mapped src_ip→"0",
dst_ip→"1", protocol→"2" etc., which put IP-address strings into
numeric KDD fields and uppercase "TCP"/"UDP" into the KDD *service*
slot that expects "http"/"ftp"/…  Every record became an unseen
category → the model flagged all 5000 as anomalies.

The fix uses build_kdd_feature_row() to translate each record into
the correct KDD schema before inference.
"""

import os
import json
import pandas as pd
import joblib

import config


# ─── Model ────────────────────────────────────────────────────────────────────

try:
    pipeline = joblib.load(config.PIPELINE_PATH)
    MODEL_LOADED = True
except Exception as e:
    print(f"Warning: Model not loaded. {e}")
    pipeline = None
    MODEL_LOADED = False


# ─── Dataset Loader ───────────────────────────────────────────────────────────

def load_network_traffic(path: str = config.NETWORK_TRAFFIC_PATH) -> pd.DataFrame:
    """
    Load network_traffic.json into a pandas DataFrame.

    Supports:
    - Standard JSON array  → pd.read_json()
    - Newline-delimited JSON (JSONL) → streamed in chunks of 1000

    Args:
        path: Path to the JSON file. Defaults to config.NETWORK_TRAFFIC_PATH.

    Returns:
        pd.DataFrame with columns:
            timestamp, src_ip, dst_ip, protocol,
            src_port, dst_port, packet_count, bytes, duration, label

    Raises:
        FileNotFoundError: If the file does not exist at the given path.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset not found at: {path}")

    file_size_mb = os.path.getsize(path) / (1024 * 1024)
    print(f"📂 Loading: {path}  ({file_size_mb:.2f} MB)")

    with open(path, "r", encoding="utf-8") as f:
        first_char = f.read(1)

    if first_char == "[":
        # Standard JSON array
        df = pd.read_json(path, dtype=False)
    else:
        # Newline-delimited JSON — memory-efficient for large files
        chunks = pd.read_json(path, lines=True, chunksize=1000, dtype=False)
        df = pd.concat(chunks, ignore_index=True)

    print(f"✅ Loaded {len(df):,} records  |  {df.shape[1]} columns")
    return df


# ─── KDD Feature Mapping ──────────────────────────────────────────────────────
#
# KDD Cup 1999 column layout (the indices the model expects):
#   "0"  = duration          (numeric, seconds)
#   "1"  = protocol_type    (categorical: tcp / udp / icmp)
#   "2"  = service          (categorical: http / ftp / domain / …)
#   "3"  = flag             (categorical: SF / REJ / RSTO / …)
#   "4"  = src_bytes        (numeric)
#   "5"  = dst_bytes        (numeric)
#   "6"-"40" = further KDD numeric features (land, wrong_fragment, …)

# Maps common dst_port values → KDD service names
_PORT_TO_SERVICE: dict = {
    80:   "http",   8080: "http",
    443:  "https",  8443: "https",
    53:   "domain",
    21:   "ftp",    20:   "ftp_data",
    22:   "ssh",
    25:   "smtp",
    110:  "pop_3",
    143:  "imap4",
    23:   "telnet",
    79:   "finger",
    194:  "IRC",    6667: "IRC",
    119:  "nntp",
    179:  "bgp",
    513:  "login",
    514:  "shell",
    517:  "talk",
}

# Ports considered inherently safe for the fallback rule
_SAFE_PORTS: frozenset = frozenset({80, 443, 53})
_MAX_SAFE_SIZE: float  = 1500.0   # standard Ethernet MTU (bytes)


def build_kdd_feature_row(record: dict) -> dict:
    """
    Convert a network_traffic.json record into a 41-column KDD-compatible row.

    Mapping:
        "1" protocol_type  ← record["protocol"].lower()  (tcp/udp/icmp)
        "2" service        ← derived from record["dst_port"]
        "3" flag           ← "SF"  (normal established connection default)
        "0" duration       ← record["duration"]
        "4" src_bytes      ← record["bytes"] or record["packet_size"]
        All other indices  ← 0

    Fallback sanity-check rule (per requirements):
        If packet_size < 1500 AND dst_port in {80, 443, 53}
        → ``_force_normal`` = True is stored in the row so the caller
          can override the model prediction to NORMAL.

    Args:
        record: One dict from network_traffic.json.

    Returns:
        Dict with string keys "0"–"40" plus a boolean "_force_normal" key.
        The caller must pop "_force_normal" before passing to the model.
    """
    row: dict = {str(i): 0 for i in range(41)}

    # ── Protocol (KDD col 1: protocol_type = tcp / udp / icmp) ───────────────
    proto = str(record.get("protocol", "tcp")).strip().lower()
    if proto not in ("tcp", "udp", "icmp"):
        proto = "tcp"       # safe default
    row["1"] = proto

    # ── Service (KDD col 2) — derived from dst_port ───────────────────────────
    try:
        dst_port = int(record.get("dst_port", 0) or 0)
    except (ValueError, TypeError):
        dst_port = 0
    row["2"] = _PORT_TO_SERVICE.get(dst_port, "other")

    # ── Flag (KDD col 3) — "SF" = normal connection established ──────────────
    row["3"] = "SF"

    # ── Duration (KDD col 0) ──────────────────────────────────────────────────
    try:
        row["0"] = float(record.get("duration", 0) or 0)
    except (ValueError, TypeError):
        row["0"] = 0.0

    # ── src_bytes (KDD col 4) — bytes sent from source ────────────────────────
    try:
        pkt_bytes = float(
            record.get("bytes") or record.get("packet_size") or 0
        )
    except (ValueError, TypeError):
        pkt_bytes = 0.0
    row["4"] = pkt_bytes

    # ── Fallback sanity-check: force NORMAL for clearly benign traffic ────────
    try:
        pkt_size = float(
            record.get("packet_size") or record.get("bytes") or 0
        )
    except (ValueError, TypeError):
        pkt_size = 0.0
    row["_force_normal"] = bool(
        pkt_size < _MAX_SAFE_SIZE and dst_port in _SAFE_PORTS
    )

    return row


# ─── Anomaly Detection ────────────────────────────────────────────────────────

def detect_anomalies(data: list) -> list:
    """
    Run anomaly detection on a list of traffic records.

    Each record is converted to a KDD-compatible 41-feature row via
    ``build_kdd_feature_row()`` so that protocol/service/flag values
    match the model's training distribution.

    Fallback rule applied: if packet_size < 1500 AND dst_port in
    {80, 443, 53} the record is forced to NORMAL (1) regardless of
    the model's output.

    Args:
        data: List of dicts from network_traffic.json (friendly column names).

    Returns:
        List of prediction values (1 = normal, -1 = anomaly).

    Raises:
        ValueError: On preprocessing or prediction failure.
    """
    if not MODEL_LOADED:
        raise RuntimeError("Model pipeline is not loaded. Check models/pipeline.pkl.")

    try:
        import numpy as np

        kdd_rows    = [build_kdd_feature_row(r) for r in data]
        force_flags = [bool(r.pop("_force_normal", False)) for r in kdd_rows]

        df = pd.DataFrame(kdd_rows)
        df.columns  = df.columns.astype(str)

        expected  = [str(i) for i in range(41)]
        cat_cols  = ["1", "2", "3"]
        num_cols  = [c for c in expected if c not in cat_cols]

        for col in expected:
            if col not in df.columns:
                df[col] = 0
        df = df[expected]

        df[cat_cols] = df[cat_cols].astype(str).fillna("missing")
        df[num_cols] = df[num_cols].apply(pd.to_numeric, errors="coerce").fillna(0)

        # Guard unseen categories
        pre    = pipeline.named_steps["preprocessor"]
        onehot = pre.named_transformers_["cat"]
        for i, col in enumerate(cat_cols):
            known = set(onehot.categories_[i])
            df[col] = df[col].apply(lambda x: x if x in known else "missing")
            if "missing" not in known:
                onehot.categories_[i] = np.append(onehot.categories_[i], "missing")

        X = pre.transform(df)
        raw_preds = pipeline.named_steps["model"].predict(X).tolist()

        # Apply fallback sanity-check rule
        result = [1 if force else pred for pred, force in zip(raw_preds, force_flags)]
        return result

    except Exception as e:
        raise ValueError(f"Error during prediction: {e}")


# ─── Full Dataset Analysis ────────────────────────────────────────────────────

def analyze_full_dataset(path: str = config.NETWORK_TRAFFIC_PATH) -> dict:
    """
    Load the full network_traffic.json, run ML predictions on every record
    using a correctly-mapped KDD feature vector, and return comprehensive
    statistics for the dashboard.

    Feature mapping strategy
    ------------------------
    ``pipeline.pkl`` was trained on KDD Cup 1999 data. We use
    ``build_kdd_feature_row()`` to translate each record into the correct
    KDD schema before inference:

        KDD "1" = protocol_type  ← protocol.lower()      (tcp/udp/icmp)
        KDD "2" = service        ← derived from dst_port  (http/domain/…)
        KDD "3" = flag           ← "SF"                   (default: normal)
        KDD "4" = src_bytes      ← bytes / packet_size
        all others               ← 0

    Fallback sanity check (per requirements)
    -----------------------------------------
    If packet_size < 1500 AND dst_port in {80, 443, 53}
    → the record is forced to NORMAL regardless of model output.

    Ground-truth label counts
    -------------------------
    When the dataset contains a "label" column the function also computes
    label_normal / label_anomaly from it so the caller can compare ML
    predictions against known ground truth.

    Returns
    -------
    dict with keys:
        available, total, normal_count, anomaly_count, anomaly_rate,
        total_bytes, avg_bytes, protocol_dist, top_src_ips,
        top_anomalous_ips, time_range, records_predicted,
        label_normal, label_anomaly  (ground-truth counts, if available)
    """
    import numpy as np

    if not os.path.exists(path):
        return {"available": False, "error": f"Dataset not found: {path}"}

    if not MODEL_LOADED:
        return {"available": False, "error": "Model pipeline not loaded"}

    try:
        # ── Load ──────────────────────────────────────────────────────────────
        df_raw  = load_network_traffic(path)
        total   = len(df_raw)
        records = df_raw.to_dict(orient="records")

        # ── Ground-truth label counts (if available) ───────────────────────────
        label_col = "label" if "label" in df_raw.columns else "attack_type" if "attack_type" in df_raw.columns else None
        label_normal = label_anomaly = 0
        if label_col:
            is_normal = df_raw[label_col].astype(str).str.lower().str.contains("normal")
            label_normal  = int(is_normal.sum())
            label_anomaly = total - label_normal

        # ── Build KDD feature DataFrame ──────────────────────────────────────
        kdd_rows    = [build_kdd_feature_row(r) for r in records]
        force_flags = [bool(r.pop("_force_normal", False)) for r in kdd_rows]

        df_kdd = pd.DataFrame(kdd_rows)
        df_kdd.columns = df_kdd.columns.astype(str)

        expected = [str(i) for i in range(41)]
        cat_cols = ["1", "2", "3"]
        num_cols = [c for c in expected if c not in cat_cols]

        for col in expected:
            if col not in df_kdd.columns:
                df_kdd[col] = 0
        df_kdd = df_kdd[expected]

        df_kdd[cat_cols] = df_kdd[cat_cols].astype(str).fillna("missing")
        df_kdd[num_cols] = (
            df_kdd[num_cols].apply(pd.to_numeric, errors="coerce").fillna(0)
        )

        # ── Guard Unseen Categories ────────────────────────────────────────────
        pre    = pipeline.named_steps["preprocessor"]
        onehot = pre.named_transformers_["cat"]
        for i, col in enumerate(cat_cols):
            known = set(onehot.categories_[i])
            df_kdd[col] = df_kdd[col].apply(
                lambda x: x if x in known else "missing"
            )
            if "missing" not in known:
                onehot.categories_[i] = np.append(onehot.categories_[i], "missing")

        # ── Batch Predict (Vectorized for Speed) ──────────────────────────────
        X = pre.transform(df_kdd)
        all_preds = pipeline.named_steps["model"].predict(X).tolist()

        # ── Apply fallback sanity-check rule ──────────────────────────────────
        # packet_size < 1500 AND dst_port in {80, 443, 53} → force NORMAL
        final_preds = [
            1 if force else pred
            for pred, force in zip(all_preds, force_flags)
        ]

        preds_arr     = np.array(final_preds)
        anomaly_mask  = preds_arr == -1
        anomaly_count = int(anomaly_mask.sum())
        normal_count  = total - anomaly_count

        # ── Statistics ────────────────────────────────────────────────────────
        # Protocol distribution
        proto_col = next(
            (c for c in ("protocol", "2") if c in df_raw.columns), None
        )
        protocol_dist: dict = {}
        if proto_col:
            protocol_dist = (
                df_raw[proto_col]
                .astype(str)
                .value_counts()
                .head(5)
                .to_dict()
            )

        # Top source IPs
        src_col = next(
            (c for c in ("src_ip", "0") if c in df_raw.columns), None
        )
        top_src_ips: dict       = {}
        top_anomalous_ips: dict = {}
        if src_col:
            top_src_ips = (
                df_raw[src_col]
                .astype(str)
                .value_counts()
                .head(5)
                .to_dict()
            )
            top_anomalous_ips = (
                df_raw.loc[anomaly_mask, src_col]
                .astype(str)
                .value_counts()
                .head(5)
                .to_dict()
            )

        # Bytes statistics
        bytes_col = next(
            (c for c in ("bytes", "packet_size") if c in df_raw.columns), None
        )
        total_bytes = 0
        avg_bytes   = 0.0
        if bytes_col:
            byte_series = pd.to_numeric(df_raw[bytes_col], errors="coerce").fillna(0)
            total_bytes = int(byte_series.sum())
            avg_bytes   = round(float(byte_series.mean()), 1)

        # Time range
        time_range = {"start": "", "end": ""}
        if "timestamp" in df_raw.columns:
            try:
                ts = pd.to_datetime(df_raw["timestamp"], errors="coerce").dropna()
                if not ts.empty:
                    time_range = {
                        "start": ts.min().strftime("%Y-%m-%d"),
                        "end":   ts.max().strftime("%Y-%m-%d"),
                    }
            except Exception:
                pass

        return {
            "available":         True,
            "total":             total,
            "normal_count":      normal_count,
            "anomaly_count":     anomaly_count,
            "anomaly_rate":      round(anomaly_count / total * 100, 1) if total else 0,
            "total_bytes":       total_bytes,
            "avg_bytes":         avg_bytes,
            "protocol_dist":     {str(k): int(v) for k, v in protocol_dist.items()},
            "top_src_ips":       {str(k): int(v) for k, v in top_src_ips.items()},
            "top_anomalous_ips": {str(k): int(v) for k, v in top_anomalous_ips.items()},
            "time_range":        time_range,
            "records_predicted": total,
            "label_normal":      label_normal,
            "label_anomaly":     label_anomaly,
        }

    except Exception as e:
        return {"available": False, "error": str(e)}


# ─── Quick Test ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Load and preview the dataset
    df = load_network_traffic()

    print("\n─── First 5 Records ──────────────────────────────────────")
    print(df.head().to_string())

    print("\n─── Schema ───────────────────────────────────────────────")
    print(df.dtypes)

    print("\n─── Null Counts ──────────────────────────────────────────")
    print(df.isnull().sum())

    if "label" in df.columns:
        print("\n─── Label Distribution ───────────────────────────────────")
        print(df["label"].value_counts())
