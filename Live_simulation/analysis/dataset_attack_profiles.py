"""
dataset_attack_profiles.py
--------------------------
Read-only audit of the TON_IoT network dataset the deployed MAD-GAN was
trained on: for every `type` label, the network behaviour visible in the
Zeek connection records (protocol, connection state, service, ports,
packets, bytes, duration) and the deployed model's detection rate on the
held-out test split (from System Code/data/evaluation/ton_iot_test_predictions.csv).

The simulator's profiles are designed against these numbers.

Usage (inner CyberSentry folder):
  .venv\\Scripts\\python.exe Live_simulation\\analysis\\dataset_attack_profiles.py
Writes Live_simulation/analysis/dataset_attack_profiles.json
"""
import json
import os

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CSV = os.path.join(ROOT, "data", "train_test_network(in).csv")
PRED = os.path.join(ROOT, "System Code", "data", "evaluation", "ton_iot_test_predictions.csv")


def share(series, top=5):
    vc = series.value_counts(normalize=True).head(top)
    return {str(k): round(float(v), 3) for k, v in vc.items()}


def q(series):
    return {"p10": float(series.quantile(0.10)), "median": float(series.median()),
            "p90": float(series.quantile(0.90))}


def main():
    df = pd.read_csv(CSV, low_memory=False)
    pred = pd.read_csv(PRED)
    df["total_pkts"] = df["src_pkts"] + df["dst_pkts"]
    out = {}
    for t, g in df.groupby("type"):
        p = pred[pred["type"] == t]
        tp = p.merge(df[["proto"]], left_on="row_index", right_index=True)
        out[t] = {
            "rows": int(len(g)),
            "label": int(g["label"].iloc[0]),
            "proto": share(g["proto"]),
            "conn_state": share(g["conn_state"]),
            "service": share(g["service"]),
            "top_dst_ports": share(g["dst_port"], 6),
            "distinct_dst_ports": int(g["dst_port"].nunique()),
            "distinct_src_ips": int(g["src_ip"].nunique()),
            "distinct_dst_ips": int(g["dst_ip"].nunique()),
            "duration_s": q(g["duration"]),
            "src_pkts": q(g["src_pkts"]),
            "dst_pkts": q(g["dst_pkts"]),
            "src_bytes": q(g["src_bytes"]),
            "dst_bytes": q(g["dst_bytes"]),
            "share_single_packet": round(float((g["total_pkts"] <= 1).mean()), 3),
            "share_lt_8_packets": round(float((g["total_pkts"] < 8).mean()), 3),
            "share_no_reply": round(float((g["dst_pkts"] == 0).mean()), 3),
            "test_rows": int(len(p)),
            "test_flagged_rate": round(float(p["prediction"].mean()), 4) if len(p) else None,
            "test_flagged_by_proto": {str(k): round(float(v), 3)
                                      for k, v in tp.groupby("proto")["prediction"].mean().items()},
        }
    path = os.path.join(HERE, "dataset_attack_profiles.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    for t, d in out.items():
        print(f"\n== {t} (rows {d['rows']}, label {d['label']}, test flagged {d['test_flagged_rate']})")
        for k in ("proto", "conn_state", "service", "top_dst_ports"):
            print(f"   {k:14s} {d[k]}")
        print(f"   ports distinct {d['distinct_dst_ports']}  srcIPs {d['distinct_src_ips']}  dstIPs {d['distinct_dst_ips']}")
        print(f"   dur {d['duration_s']}  srcpk {d['src_pkts']}  dstpk {d['dst_pkts']}")
        print(f"   srcB {d['src_bytes']}  dstB {d['dst_bytes']}")
        print(f"   1pkt {d['share_single_packet']}  <8pkt {d['share_lt_8_packets']}  noreply {d['share_no_reply']}  "
              f"flagged_by_proto {d['test_flagged_by_proto']}")
    print("\n[+] wrote", path)


if __name__ == "__main__":
    main()
