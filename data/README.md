# data/

This folder contains all datasets used by the Network Anomaly Detection project.

## Files

| File | Description |
|---|---|
| `network_traffic.json` | ~5000 network traffic records for analysis/testing. Place your file here. |
| `kddcup.data_10_percent` | 10% sample of the KDD Cup 1999 dataset used for model training. |

## Expected Format for `network_traffic.json`

Each record should have the following fields:

```json
[
  {
    "0": "192.168.0.1",   // src_ip
    "1": "192.168.0.2",   // dst_ip
    "2": "TCP",           // protocol
    "3": 1234,            // src_port  (0–65535)
    "4": 80,              // dst_port  (0–65535)
    "5": 100              // packet_size (>= 0)
  }
]
```

> **Note:** Do NOT commit sensitive network captures to version control.
> Add large dataset files to `.gitignore`.
