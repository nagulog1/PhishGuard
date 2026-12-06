"""PhishGuard API.

POST /check {"url": "..."} -> verdict, score and top reasons.

Privacy: URLs are never written to disk or logs. The in-memory cache is keyed
by a salted SHA-256 of the URL (the salt is random per process), holds only
the verdict, is bounded in size and expires entries, so it is lost on restart.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sys
import time
from collections import OrderedDict
from threading import Lock

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishguard.model import DEFAULT_MODEL, Predictor  # noqa: E402

CACHE_SIZE = int(os.environ.get("PHISHGUARD_CACHE_SIZE", "50000"))
CACHE_TTL = int(os.environ.get("PHISHGUARD_CACHE_TTL", "3600"))
MAX_URL_LEN = 4096


class TTLCache:
    def __init__(self, maxsize: int, ttl: int):
        self.maxsize, self.ttl = maxsize, ttl
        self._d: OrderedDict[bytes, tuple[float, dict]] = OrderedDict()
        self._lock = Lock()
        self._salt = secrets.token_bytes(16)
        self.hits = self.misses = 0

    def key(self, url: str) -> bytes:
        return hashlib.sha256(self._salt + url.encode("utf-8", "surrogatepass")).digest()

    def get(self, k: bytes):
        with self._lock:
            item = self._d.get(k)
            if item and item[0] > time.monotonic():
                self._d.move_to_end(k)
                self.hits += 1
                return item[1]
            if item:
                del self._d[k]
            self.misses += 1
            return None

    def put(self, k: bytes, v: dict) -> None:
        with self._lock:
            self._d[k] = (time.monotonic() + self.ttl, v)
            self._d.move_to_end(k)
            while len(self._d) > self.maxsize:
                self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)


class CheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=MAX_URL_LEN)


class Reason(BaseModel):
    feature: str
    text: str
    weight: float


class CheckResponse(BaseModel):
    verdict: str
    score: float
    reasons: list[Reason]
    allowlisted: bool
    cached: bool
    model_version: str
    latency_ms: float


predictor = Predictor(model_path=os.environ.get("PHISHGUARD_MODEL", DEFAULT_MODEL))
cache = TTLCache(CACHE_SIZE, CACHE_TTL)
app = FastAPI(title="PhishGuard", version=predictor.version)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(chrome-extension://[a-p]{32}|http://localhost(:\d+)?|http://127\.0\.0\.1(:\d+)?)$",
    allow_methods=["POST", "GET"],
    allow_headers=["content-type"],
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "model_version": predictor.version,
            "thresholds": {"amber": predictor.t_amber, "red": predictor.t_red},
            "cache_entries": len(cache), "allowlist_size": len(predictor.allowlist)}


@app.post("/check", response_model=CheckResponse)
def check(req: CheckRequest) -> CheckResponse:
    t0 = time.perf_counter()
    url = req.url.strip()
    if url.lower().startswith(("chrome:", "about:", "file:", "data:", "javascript:", "chrome-extension:")):
        raise HTTPException(status_code=422, detail="only web URLs can be checked")
    k = cache.key(url)
    hit = cache.get(k)
    if hit is None:
        r = predictor.predict(url)
        hit = {"verdict": r.verdict, "score": round(r.score, 4), "reasons": r.reasons,
               "allowlisted": r.allowlisted}
        cache.put(k, hit)
        cached = False
    else:
        cached = True
    return CheckResponse(**hit, cached=cached, model_version=predictor.version,
                         latency_ms=round((time.perf_counter() - t0) * 1000, 3))
