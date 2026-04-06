"""
analytics.py
────────────
Pure helper functions for dashboard analytics.
Imported by app.py — no Flask dependencies here.
"""
import os
import pandas as pd


# ─── Feature 1: Session Summary ───────────────────────────────────────────────

def get_session_summary(events: list) -> dict:
    """
    Compute summary counters from the in-memory event list.

    Args:
        events: list of event dicts from history_events deque

    Returns:
        dict with total, anomaly_count, normal_count, last_seen, top_severity
    """
    total          = len(events)
    anomaly_count  = sum(1 for e in events if e.get("status") == "ANOMALY")
    normal_count   = total - anomaly_count

    # Severity breakdown
    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for e in events:
        sev = (e.get("severity") or "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    last_seen = events[-1].get("timestamp", "") if events else ""

    return {
        "total":           total,
        "anomaly_count":   anomaly_count,
        "normal_count":    normal_count,
        "severity_counts": severity_counts,
        "last_seen":       last_seen,
    }


# ─── Feature 2: Severity Timeline ─────────────────────────────────────────────

def get_severity_timeline(events: list, n: int = 20) -> dict:
    """
    Returns the last N events as a severity timeline (for chart rendering).

    Returns:
        dict with labels (timestamps) and low/medium/high count per slot
    """
    recent = list(events)[-n:]
    labels = []
    low_vals, med_vals, high_vals = [], [], []

    for e in recent:
        ts  = e.get("timestamp", "")
        sev = (e.get("severity") or "LOW").upper()
        labels.append(ts[11:19] if len(ts) >= 19 else ts)  # HH:MM:SS
        low_vals.append(1  if sev == "LOW"    else 0)
        med_vals.append(1  if sev == "MEDIUM" else 0)
        high_vals.append(1 if sev == "HIGH"   else 0)

    return {
        "labels": labels,
        "low":    low_vals,
        "medium": med_vals,
        "high":   high_vals,
    }


# ─── Feature 3: Batch Predict ─────────────────────────────────────────────────

def batch_predict_dataset(path: str, pipeline, n: int = 500) -> dict:
    """
    Load up to N records from network_traffic.json, run the ML pipeline,
    and return a summary dict.

    Args:
        path:     Path to network_traffic.json
        pipeline: Loaded sklearn Pipeline object
        n:        Max records to predict (keeps it fast)

    Returns:
        dict with total, anomaly_count, normal_count, anomaly_rate, top_anomalous_ips
    """
    if not os.path.exists(path):
        return {"error": "network_traffic.json not found in data/", "available": False}

    try:
        # ── Load (limit rows for performance) ────────────────────────────────
        with open(path, "r", encoding="utf-8") as f:
            first_char = f.read(1)

        if first_char == "[":
            df_raw = pd.read_json(path, dtype=False).head(n)
        else:
            chunks = pd.read_json(path, lines=True, chunksize=n, dtype=False)
            df_raw = next(iter(chunks))

        df_raw = df_raw.reset_index(drop=True)
        total  = len(df_raw)

        # ── Align columns to 41 KDD features ─────────────────────────────────
        # Map common field names to numeric indices if needed
        col_map = {
            "src_ip": "0", "dst_ip": "1", "protocol": "2",
            "src_port": "3", "dst_port": "4", "bytes": "5",
            "packet_count": "6", "duration": "7",
        }
        df = df_raw.rename(columns={k: v for k, v in col_map.items() if k in df_raw.columns})
        df.columns = df.columns.astype(str)

        expected  = [str(i) for i in range(41)]
        cat_cols  = ["1", "2", "3"]
        num_cols  = [c for c in expected if c not in cat_cols]

        for col in expected:
            if col not in df.columns:
                df[col] = 0

        df = df[expected]
        df[cat_cols] = df[cat_cols].astype(str).fillna("missing")
        df[num_cols] = df[num_cols].apply(pd.to_numeric, errors="coerce").fillna(0)

        # ── Guard unseen categories ────────────────────────────────────────────
        import numpy as np
        pre    = pipeline.named_steps["preprocessor"]
        onehot = pre.named_transformers_["cat"]
        for i, col in enumerate(cat_cols):
            known = set(onehot.categories_[i])
            df[col] = df[col].apply(lambda x: x if x in known else "missing")
            if "missing" not in known:
                onehot.categories_[i] = np.append(onehot.categories_[i], "missing")

        # ── Predict ───────────────────────────────────────────────────────────
        X     = pre.transform(df)
        preds = pipeline.named_steps["model"].predict(X)

        anomaly_mask  = preds == -1
        anomaly_count = int(anomaly_mask.sum())
        normal_count  = total - anomaly_count

        # ── Top anomalous source IPs ───────────────────────────────────────────
        top_ips = {}
        src_col = "src_ip" if "src_ip" in df_raw.columns else ("0" if "0" in df_raw.columns else None)
        if src_col:
            anomalous_ips = df_raw.loc[anomaly_mask, src_col]
            top_ips = anomalous_ips.value_counts().head(5).to_dict()

        return {
            "available":     True,
            "total":         total,
            "anomaly_count": anomaly_count,
            "normal_count":  normal_count,
            "anomaly_rate":  round(anomaly_count / total * 100, 1) if total else 0,
            "top_anomalous_ips": {str(k): int(v) for k, v in top_ips.items()},
            "records_scanned": total,
        }

    except Exception as e:
        return {"error": str(e), "available": False}
