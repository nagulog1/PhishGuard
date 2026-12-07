"""Loads the trained bundle and turns a URL into a verdict, a score and reasons."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

import hashlib
import json

import numpy as np

from .features import FEATURE_NAMES, extract, parse_url

MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
# Metadata (thresholds, features, model file name and checksum). The model itself is
# stored in XGBoost's own JSON format, which loads across XGBoost versions and
# operating systems, unlike a pickle.
DEFAULT_MODEL = os.path.join(MODELS_DIR, "phishguard_meta.json")
DEFAULT_ALLOWLIST = os.path.join(os.path.dirname(__file__), "..", "models", "allowlist.txt")

# Human-readable explanation for each feature when it pushes towards "phishing".
REASON_TEXT = {
    "url_len": "Very long URL ({v:.0f} characters)",
    "host_len": "Unusually long host name ({v:.0f} characters)",
    "path_len": "Long, complex path ({v:.0f} characters)",
    "query_len": "Long query string ({v:.0f} characters)",
    "n_dots_host": "Many dots in the host name ({v:.0f})",
    "n_hyphens_host": "Hyphens in the host name ({v:.0f})",
    "n_subdomains": "Many subdomains ({v:.0f})",
    "n_digits_host": "Digits in the host name ({v:.0f})",
    "has_ip_host": "Uses a raw IP address instead of a domain name",
    "has_at": "Contains '@', which can hide the real destination",
    "has_port": "Uses a non-standard port",
    "has_double_slash_path": "Contains '//' inside the path (possible redirect)",
    "path_depth": "Deeply nested path ({v:.0f} levels)",
    "n_query_params": "Many query parameters ({v:.0f})",
    "n_special": "Many special characters ({v:.0f})",
    "digit_ratio": "High share of digits ({v:.0%})",
    "domain_entropy": "Domain name looks random (entropy {v:.2f})",
    "url_entropy": "URL looks random (entropy {v:.2f})",
    "n_sus_keywords": "Contains phishing keywords such as 'login' or 'verify' ({v:.0f})",
    "brand_outside_domain": "Mentions a well-known brand outside its real domain",
    "brand_in_domain_not_exact": "Domain contains a brand name but is not the brand's domain",
    "sus_tld": "Uses a top-level domain often abused for phishing",
    "is_shortener": "Link shortener hides the destination",
    "has_punycode": "Punycode domain (possible look-alike characters)",
    "tld_len": "Unusual top-level domain length ({v:.0f})",
    "longest_token": "Contains a very long token ({v:.0f} characters)",
    "domain_label_len": "Domain name length is typical of throwaway domains ({v:.0f})",
    "max_consonant_run": "Domain has a long run of consonants ({v:.0f}), typical of generated names",
    "vowel_ratio_domain": "Domain has an unusual vowel ratio ({v:.0%})",
    "domain_has_digit": "Domain name contains digits",
    "risky_extension": "Path ends in a script or file extension",
    "https_token": "Contains 'http(s)' inside the host or path to look trustworthy",
    "has_tilde": "Contains '~' (user directory on shared hosting)",
    "n_hyphens_path": "Many hyphens in the path ({v:.0f})",
    "non_ascii": "Contains non-ASCII characters",
}


@dataclass
class Result:
    verdict: str  # "safe" | "suspicious" | "phishing"
    score: float
    reasons: list[dict] = field(default_factory=list)
    allowlisted: bool = False


def load_allowlist(path: str = DEFAULT_ALLOWLIST) -> frozenset[str]:
    if not os.path.exists(path):
        return frozenset()
    with open(path) as f:
        return frozenset(l.strip().lower() for l in f if l.strip() and not l.startswith("#"))


class _BoosterModel:
    """Plain XGBoost Booster (no scikit-learn wrapper), so serving works with any
    XGBoost >= 2.0 regardless of the installed scikit-learn version."""

    def __init__(self, path: str):
        import xgboost as xgb
        self._xgb = xgb
        self.booster = xgb.Booster()
        self.booster.load_model(path)

    def _dm(self, X):
        return self._xgb.DMatrix(np.asarray(X, dtype=np.float32), feature_names=list(FEATURE_NAMES))

    def predict_proba(self, X) -> np.ndarray:
        p = self.booster.predict(self._dm(X))
        return np.column_stack([1 - p, p])

    def contributions(self, X) -> np.ndarray:
        return self.booster.predict(self._dm(X), pred_contribs=True)


def _load_model(path: str, kind: str, sha256: str | None):
    with open(path, "rb") as f:
        data = f.read()
    if path.endswith(".json"):  # tolerate Windows line endings added by a checkout or editor
        data = data.replace(b"\r\n", b"\n")
    if sha256 and hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(
            f"{os.path.basename(path)} is damaged or incomplete (checksum mismatch). "
            "Download the repository again, or rebuild it with scripts/train.py.")
    if kind == "xgboost":
        return _BoosterModel(path)
    import joblib  # logistic regression / random forest fallback
    return joblib.load(path)


class Predictor:
    def __init__(self, model_path: str = DEFAULT_MODEL, allowlist_path: str = DEFAULT_ALLOWLIST,
                 use_allowlist: bool = True):
        with open(model_path, encoding="utf-8") as f:
            meta = json.load(f)
        self.kind = meta["kind"]
        self.version = meta["version"]
        self.t_amber = float(meta["thresholds"]["amber"])
        self.t_red = float(meta["thresholds"]["red"])
        if tuple(meta["feature_names"]) != FEATURE_NAMES:
            raise RuntimeError("model was trained with different features; retrain it")
        self.model = _load_model(os.path.join(os.path.dirname(model_path), meta["model_file"]),
                                 self.kind, meta.get("sha256"))
        self.allowlist = load_allowlist(allowlist_path) if use_allowlist else frozenset()

    def verdict_for(self, score: float) -> str:
        if score >= self.t_red:
            return "phishing"
        if score >= self.t_amber:
            return "suspicious"
        return "safe"

    def _contributions(self, x: np.ndarray) -> np.ndarray:
        if self.kind == "xgboost":
            return self.model.contributions(x)[0, :-1]
        if self.kind == "logreg":
            scaler, clf = self.model.named_steps["scaler"], self.model.named_steps["clf"]
            return (scaler.transform(x) * clf.coef_)[0]
        # random forest: fall back to global importances weighted by deviation from 0
        return self.model.feature_importances_ * (x[0] != 0)

    def is_allowlisted(self, url: str) -> bool:
        p = parse_url(url)
        return p.registered_domain in self.allowlist or p.host in self.allowlist

    def score_batch(self, urls: list[str]) -> np.ndarray:
        """Scores only (no reasons), for offline evaluation. Same features and allowlist."""
        X = np.array([[f[n] for n in FEATURE_NAMES] for f in map(extract, urls)], dtype=np.float32)
        s = self.model.predict_proba(X)[:, 1]
        if self.allowlist:
            s = np.where([self.is_allowlisted(u) for u in urls], 0.0, s)
        return s

    def predict(self, url: str, n_reasons: int = 3) -> Result:
        p = parse_url(url)
        if p.registered_domain in self.allowlist or p.host in self.allowlist:
            return Result("safe", 0.0, [{"feature": "allowlist",
                                         "text": f"{p.registered_domain} is on the allowlist",
                                         "weight": 0.0}], True)
        feats = extract(url)
        x = np.array([[feats[n] for n in FEATURE_NAMES]], dtype=np.float32)
        score = float(self.model.predict_proba(x)[0, 1])
        verdict = self.verdict_for(score)
        contrib = self._contributions(x)
        order = np.argsort(-contrib)
        reasons = []
        if verdict != "safe":
            for i in order[:n_reasons]:
                if contrib[i] <= 0:
                    break
                name = FEATURE_NAMES[i]
                reasons.append({"feature": name, "text": REASON_TEXT[name].format(v=feats[name]),
                                "weight": round(float(contrib[i]), 3)})
        else:
            reasons.append({"feature": "model", "text": "No strong phishing signals in the URL",
                            "weight": 0.0})
        return Result(verdict, score, reasons)
