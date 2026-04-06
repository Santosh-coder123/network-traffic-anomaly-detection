"""
config.py - Centralized configuration for the Network Anomaly Detection project.
All file paths and settings are defined here to avoid hardcoding across modules.
"""

import os

# ─── Base Directory ────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ─── Folder Paths ─────────────────────────────────────────────────────────────
DATA_DIR   = os.path.join(BASE_DIR, "data")
MODELS_DIR = os.path.join(BASE_DIR, "models")
LOGS_DIR   = os.path.join(BASE_DIR, "logs")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# ─── Key File Paths ───────────────────────────────────────────────────────────
PIPELINE_PATH          = os.path.join(MODELS_DIR, "pipeline.pkl")
NETWORK_TRAFFIC_PATH   = os.path.join(DATA_DIR,   "network_traffic_large.json")
KDDCUP_DATA_PATH       = os.path.join(DATA_DIR,   "kddcup.data_10_percent")
APP_LOGS_PATH          = os.path.join(LOGS_DIR,   "logs.jsonl")

# ─── App Settings ─────────────────────────────────────────────────────────────
DEBUG          = True
MAX_EVENTS     = 2000       # Bounded in-memory event history
SHODAN_API_KEY = "PUT_YOUR_KEY_HERE"
