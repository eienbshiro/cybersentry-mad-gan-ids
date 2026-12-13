"""
validate_laptop_dataset.py - checks the collected laptop normal-traffic sessions before they are used for training.

  .venv\\Scripts\\python.exe "System Code\\experiments\\laptop_normal\\validate_laptop_dataset.py"
Writes experiments/results/laptop_dataset_validation.json
"""
import glob
import json
import os

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
SIM_LAB_PORTS = {18054, 18090, 28054, 28090, 18080, 18021, 18053}   # lab-only high ports (never used on Wi-Fi)
FEATURES = ["src_port", "dst_port", "proto", "duration", "src_bytes", "dst_bytes", "src_pkts", "src_ip_bytes",
            "dst_pkts", "dst_ip_bytes", "total_bytes", "total_pkts", "byte_rate", "pkt_rate", "avg_src_pkt_size",
            "avg_dst_pkt_size", "src_dst_byte_ratio", "src_dst_pkt_ratio"]


def main():
    out = {}
    for f in sorted(glob.glob(os.path.join(HERE, "data", "laptop_normal_flows_*.csv"))):
        name = os.path.basename(f)
        df = pd.read_csv(f)
        X = df[FEATURES]
        checks = {
            "rows": int(len(df)),
            "minutes_covered": round(float(df["t_start_s"].max() - df["t_start_s"].min()) / 60, 1),
            "largest_gap_s": round(float(np.diff(np.sort(df["t_start_s"].to_numpy())).max()), 1) if len(df) > 1 else None,
            "ip_proto": {str(k): int(v) for k, v in df["ip_proto"].value_counts().items()},
            "direction": {k: int(v) for k, v in df["direction"].value_counts().items()},
            "end_reason": {k: int(v) for k, v in df["end_reason"].value_counts().items()},
            "conn_state": {k: int(v) for k, v in df["conn_state"].value_counts().items()},
            "top_dst_ports": {str(int(k)): int(v) for k, v in df["dst_port"].value_counts().head(8).items()},
            "non_finite_values": int((~np.isfinite(X.to_numpy(float))).sum()),
            "negative_values": int((X.to_numpy(float) < 0).sum()),
            "flows_with_zero_packets": int((df["total_pkts"] < 1).sum()),
            "totals_inconsistent": int(((df["src_pkts"] + df["dst_pkts"] - df["total_pkts"]).abs() > 1e-6).sum()
                                       + ((df["src_bytes"] + df["dst_bytes"] - df["total_bytes"]).abs() > 1e-6).sum()),
            "duplicate_feature_rows": int(X.duplicated().sum()),
            "flows_touching_lab_ports": int(df["dst_port"].isin(SIM_LAB_PORTS).sum() + df["src_port"].isin(SIM_LAB_PORTS).sum()),
            "medians": {c: float(df[c].median()) for c in ("duration", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes")},
            "share_single_packet": round(float((df["total_pkts"] <= 1).mean()), 3),
            "share_tcp_complete_SF": round(float((df["conn_state"] == "SF").mean()), 3),
        }
        meta = os.path.join(HERE, "data", "collection_meta_" + name[len("laptop_normal_flows_"):-4] + ".json")
        if os.path.exists(meta):
            checks["collection_meta"] = json.load(open(meta, encoding="utf-8-sig"))
        problems = []
        if checks["non_finite_values"] or checks["negative_values"]:
            problems.append("non-finite or negative feature values")
        if checks["flows_with_zero_packets"]:
            problems.append("flows with zero packets")
        if checks["totals_inconsistent"]:
            problems.append("total_pkts/total_bytes inconsistent")
        if checks["flows_touching_lab_ports"]:
            problems.append("flows on simulator lab ports (possible simulator contamination)")
        checks["problems"] = problems or ["none"]
        out[name] = checks
    path = os.path.join(EXP, "results", "laptop_dataset_validation.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
