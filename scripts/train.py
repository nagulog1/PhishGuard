"""Train the baseline and tree models, tune thresholds on validation, save the best.

Usage: python scripts/train.py data/processed
Writes models/phishguard.json + models/phishguard_meta.json and reports/train_metrics.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from multiprocessing import Pool

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from phishguard.features import FEATURE_NAMES, extract_vector  # noqa: E402

SEED = 7
# Thresholds are chosen on the VALIDATION split only:
#   red   (warning page): highest recall with val false-positive rate <= RED_FPR
#   amber (badge only)  : highest recall with val false-positive rate <= AMBER_FPR
RED_FPR = 0.005
AMBER_FPR = 0.03


def featurize(df: pd.DataFrame, cache: str) -> np.ndarray:
    if os.path.exists(cache):
        z = np.load(cache, allow_pickle=False)
        if z["n"] == len(df) and tuple(z["names"]) == FEATURE_NAMES:
            return z["X"]
    t = time.time()
    with Pool() as pool:
        X = np.array(pool.map(extract_vector, df["url"].tolist(), chunksize=2000), dtype=np.float32)
    print(f"featurized {len(df)} URLs in {time.time() - t:.1f}s")
    np.savez_compressed(cache, X=X, n=len(df), names=np.array(FEATURE_NAMES))
    return X


def threshold_at_fpr(y: np.ndarray, s: np.ndarray, max_fpr: float) -> float:
    neg = np.sort(s[y == 0])
    k = int(np.floor(max_fpr * len(neg)))
    # threshold strictly above the (k+1)-th highest negative score
    t = neg[-(k + 1)] if k < len(neg) else 0.0
    return float(np.nextafter(np.float32(t), np.float32(1.0)))


def metrics(y, s, t) -> dict:
    p = (s >= t).astype(int)
    return {
        "threshold": round(float(t), 4),
        "precision": round(precision_score(y, p, zero_division=0), 4),
        "recall": round(recall_score(y, p), 4),
        "f1": round(f1_score(y, p), 4),
        "fpr": round(float(((p == 1) & (y == 0)).sum() / max((y == 0).sum(), 1)), 4),
        "roc_auc": round(roc_auc_score(y, s), 4),
        "pr_auc": round(average_precision_score(y, s), 4),
        "n_pos": int(y.sum()), "n_neg": int((y == 0).sum()),
    }


def main(processed: str) -> None:
    df = pd.read_csv(f"{processed}/urls.csv.gz", low_memory=False)
    X = featurize(df, f"{processed}/features.npz")
    y = df["label"].to_numpy()
    sp = df["split"].to_numpy()
    tr, va, te, pop = (sp == "train"), (sp == "val"), (sp == "test"), (sp == "popular")

    models = {
        "logreg": Pipeline([("scaler", StandardScaler()),
                            ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", C=1.0))]),
        "random_forest": RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=-1,
                                                class_weight="balanced", random_state=SEED),
        "xgboost": XGBClassifier(n_estimators=600, max_depth=8, learning_rate=0.08, subsample=0.8,
                                 colsample_bytree=0.8, tree_method="hist", n_jobs=4,
                                 eval_metric="aucpr", random_state=SEED),
    }
    report, fitted = {}, {}
    for name, m in models.items():
        t = time.time()
        m.fit(X[tr], y[tr])
        fit_s = time.time() - t
        s_va = m.predict_proba(X[va])[:, 1]
        s_te = m.predict_proba(X[te])[:, 1]
        s_pop = m.predict_proba(X[pop])[:, 1]
        t_red = threshold_at_fpr(y[va], s_va, RED_FPR)
        t_amb = threshold_at_fpr(y[va], s_va, AMBER_FPR)
        report[name] = {
            "fit_seconds": round(fit_s, 1),
            "val@0.5": metrics(y[va], s_va, 0.5),
            "test@0.5": metrics(y[te], s_te, 0.5),
            "popular_fpr@0.5": round(float((s_pop >= 0.5).mean()), 4),
            "thresholds": {"amber": t_amb, "red": t_red},
            "test@red": metrics(y[te], s_te, t_red),
            "popular_fpr@red": round(float((s_pop >= t_red).mean()), 4),
        }
        fitted[name] = m
        print(name, json.dumps(report[name], indent=1))

    best = max(report, key=lambda k: report[k]["val@0.5"]["pr_auc"])
    print("best on validation PR-AUC:", best)
    os.makedirs(f"{ROOT}/models", exist_ok=True)
    os.makedirs(f"{ROOT}/reports", exist_ok=True)
    version = f"{best}-{time.strftime('%Y%m%d')}"
    if best == "xgboost":
        model_file = "phishguard.json"
        fitted[best].save_model(f"{ROOT}/models/{model_file}")
    else:
        model_file = "phishguard.joblib"
        joblib.dump(fitted[best], f"{ROOT}/models/{model_file}", compress=3)
    with open(f"{ROOT}/models/{model_file}", "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    meta = {"kind": best, "version": version, "model_file": model_file, "sha256": digest,
            "feature_names": list(FEATURE_NAMES), "thresholds": report[best]["thresholds"],
            "split": "phishing by first-seen date (train<2024-07, val 2024-H2, test>=2025); "
                     "legit by registered-domain hash; domains disjoint across splits"}
    with open(f"{ROOT}/models/phishguard_meta.json", "w") as fh:
        json.dump(meta, fh, indent=2)
    if best == "xgboost":
        imp = dict(zip(FEATURE_NAMES, fitted[best].feature_importances_.round(4).tolist()))
        report["xgboost_feature_importance"] = dict(sorted(imp.items(), key=lambda kv: -kv[1]))
    report["best"] = best
    report["red_fpr_target_on_val"] = RED_FPR
    report["amber_fpr_target_on_val"] = AMBER_FPR
    with open(f"{ROOT}/reports/train_metrics.json", "w") as f:
        json.dump(report, f, indent=2)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/processed")
