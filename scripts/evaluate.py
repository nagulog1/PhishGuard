"""Week-3 evaluation: held-out test, fresh feed, popular-site false alarms, latency.

Usage: python scripts/evaluate.py data/processed
Writes reports/eval_metrics.json and reports/eval_report.md.
"""
from __future__ import annotations

import json
import os
import socket
import statistics
import subprocess
import sys
import time

import httpx
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from phishguard.model import Predictor  # noqa: E402

SEED = 7


def pr(y, alarm):
    tp = int(((alarm == 1) & (y == 1)).sum())
    fp = int(((alarm == 1) & (y == 0)).sum())
    fn = int(((alarm == 0) & (y == 1)).sum())
    return {"precision": round(tp / max(tp + fp, 1), 4), "recall": round(tp / max(tp + fn, 1), 4),
            "fpr": round(fp / max((y == 0).sum(), 1), 4), "tp": tp, "fp": fp, "fn": fn}


def pct(xs, q):
    return round(float(np.percentile(xs, q)), 3)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_latency(urls: list[str]) -> dict:
    port = free_port()
    env = dict(os.environ, PYTHONPATH=ROOT)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "api.main:app", "--port", str(port),
                             "--no-access-log", "--log-level", "warning"], cwd=ROOT, env=env)
    base = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(timeout=10, trust_env=False) as c:
            for _ in range(100):
                try:
                    if c.get(base + "/health").status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            c.post(base + "/check", json={"url": "warmup.example.com"})
            cold, warm, server = [], [], []
            for u in urls:
                t = time.perf_counter()
                r = c.post(base + "/check", json={"url": u})
                cold.append((time.perf_counter() - t) * 1000)
                server.append(r.json()["latency_ms"])
            for u in urls:
                t = time.perf_counter()
                r = c.post(base + "/check", json={"url": u})
                warm.append((time.perf_counter() - t) * 1000)
                assert r.json()["cached"]
    finally:
        proc.terminate()
        proc.wait()
    return {
        "n": len(urls),
        "uncached_roundtrip_ms": {"p50": pct(cold, 50), "p95": pct(cold, 95), "mean": round(statistics.mean(cold), 3)},
        "cached_roundtrip_ms": {"p50": pct(warm, 50), "p95": pct(warm, 95), "mean": round(statistics.mean(warm), 3)},
        "server_side_uncached_ms": {"p50": pct(server, 50), "p95": pct(server, 95)},
    }


def main(processed: str) -> None:
    df = pd.read_csv(f"{processed}/urls.csv.gz", low_memory=False)
    pm = Predictor(use_allowlist=False)
    pa = Predictor(use_allowlist=True)
    sets = {k: df[df["split"] == k].reset_index(drop=True) for k in ("val", "test", "fresh", "popular")}

    def scores(p: Predictor, d: pd.DataFrame) -> np.ndarray:
        return p.score_batch(d["url"].tolist())

    out = {"model_version": pm.version, "thresholds": {"amber": pm.t_amber, "red": pm.t_red}}

    # --- held-out test (time + domain split)
    te = sets["test"]
    y = te["label"].to_numpy()
    s = scores(pm, te)
    out["test"] = {
        "n_phish": int(y.sum()), "n_legit": int((y == 0).sum()),
        "roc_auc": round(roc_auc_score(y, s), 4), "pr_auc": round(average_precision_score(y, s), 4),
        "at_0.5": pr(y, (s >= 0.5).astype(int)),
        "at_red(warning page)": pr(y, (s >= pm.t_red).astype(int)),
        "at_amber(badge or worse)": pr(y, (s >= pm.t_amber).astype(int)),
    }
    s_allow = scores(pa, te)
    out["test"]["at_red_with_allowlist"] = pr(y, (s_allow >= pa.t_red).astype(int))
    by_month = te[te["label"] == 1].assign(hit=(s[y == 1] >= pm.t_red)).groupby(te["date"].str[:7])["hit"].mean()
    out["test"]["recall_at_red_by_month"] = {k: round(float(v), 3) for k, v in by_month.items()}
    legit_src = te[te["label"] == 0].assign(fa=(s[y == 0] >= pm.t_red)).groupby("source")["fa"].mean()
    out["test"]["fpr_at_red_by_legit_source"] = {k: round(float(v), 4) for k, v in legit_src.items()}

    # precision if phishing were only 1% of checked URLs (more realistic than a ~50/50 test set)
    r, f = out["test"]["at_red(warning page)"]["recall"], out["test"]["at_red(warning page)"]["fpr"]
    prev = 0.01
    out["test"]["precision_at_1pct_prevalence_red"] = round(r * prev / (r * prev + f * (1 - prev)), 4)

    # --- fresh, different source
    fr = sets["fresh"]
    sf = scores(pm, fr)
    out["fresh_phishing_database"] = {"n": len(fr), "recall_at_red": round(float((sf >= pm.t_red).mean()), 4),
                                      "recall_at_amber": round(float((sf >= pm.t_amber).mean()), 4)}

    # --- popular sites false alarms
    po = sets["popular"]
    sp = scores(pm, po)
    spa = scores(pa, po)
    top1k = (po["rank"] <= 1000).to_numpy()
    out["popular_crux_top10k"] = {
        "n": len(po),
        "false_alarm_rate_red_model_only": round(float((sp >= pm.t_red).mean()), 4),
        "amber_or_red_rate_model_only": round(float((sp >= pm.t_amber).mean()), 4),
        "false_alarm_rate_red_top1k_model_only": round(float((sp[top1k] >= pm.t_red).mean()), 4),
        "false_alarm_rate_red_rank1k_10k_model_only": round(float((sp[~top1k] >= pm.t_red).mean()), 4),
        "false_alarm_rate_red_with_allowlist": round(float((spa >= pa.t_red).mean()), 4),
        "amber_or_red_rate_with_allowlist": round(float((spa >= pa.t_amber).mean()), 4),
        "flagged_red_with_allowlist": po.loc[spa >= pa.t_red, "norm"].tolist(),
    }

    # --- threshold sweep on validation (what the thresholds were tuned on)
    va = sets["val"]
    yv = va["label"].to_numpy()
    sv = scores(pm, va)
    sweep = []
    for t in (0.5, 0.6, 0.7, 0.8, 0.85, 0.9, round(pm.t_red, 3), 0.95, 0.97, 0.99):
        sweep.append({"threshold": t, **{k: v for k, v in pr(yv, (sv >= t).astype(int)).items()
                                          if k in ("precision", "recall", "fpr")},
                      "popular_fpr": round(float((sp >= t).mean()), 4)})
    out["val_threshold_sweep"] = sweep

    # --- latency
    rng = np.random.default_rng(SEED)
    sample = te["url"].iloc[rng.choice(len(te), 2000, replace=False)].tolist()
    t_in = []
    for u in sample:
        t = time.perf_counter()
        pm.predict(u)
        t_in.append((time.perf_counter() - t) * 1000)
    out["latency"] = {"in_process_predict_ms": {"p50": pct(t_in, 50), "p95": pct(t_in, 95)},
                      **http_latency(sample[:1000])}

    os.makedirs(f"{ROOT}/reports", exist_ok=True)
    with open(f"{ROOT}/reports/eval_metrics.json", "w") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps({k: v for k, v in out.items() if k != "popular_crux_top10k"}, indent=1))
    print(json.dumps(out["popular_crux_top10k"], indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/processed")
