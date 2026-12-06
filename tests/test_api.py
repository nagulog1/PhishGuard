from fastapi.testclient import TestClient

from api.main import app, cache, predictor

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_check_shape_and_cache():
    url = "http://secure-login-paypal.com.verify-account.xyz/webscr/login.php"
    r1 = client.post("/check", json={"url": url}).json()
    assert r1["verdict"] in {"safe", "suspicious", "phishing"}
    assert 0.0 <= r1["score"] <= 1.0
    assert r1["cached"] is False
    assert r1["reasons"]
    r2 = client.post("/check", json={"url": url}).json()
    assert r2["cached"] is True
    assert r2["score"] == r1["score"]


def test_obvious_phish_is_flagged():
    r = client.post("/check", json={"url": "http://198.51.100.7/paypal.com/webscr/login/verify-account.php"}).json()
    assert r["verdict"] in {"suspicious", "phishing"}
    assert any(x["feature"] != "model" for x in r["reasons"])


def test_allowlisted_domain_is_safe():
    dom = next(d for d in sorted(predictor.allowlist) if "." in d)
    r = client.post("/check", json={"url": f"https://{dom}/"}).json()
    assert r["verdict"] == "safe" and r["allowlisted"] is True


def test_rejects_non_web_and_oversize():
    assert client.post("/check", json={"url": "chrome://settings"}).status_code == 422
    assert client.post("/check", json={"url": "x" * 5000}).status_code == 422
    assert client.post("/check", json={}).status_code == 422


def test_cache_does_not_store_plain_urls():
    url = "https://unique-test-url.example.org/some/path"
    client.post("/check", json={"url": url})
    for k, (_, v) in cache._d.items():
        assert isinstance(k, bytes) and len(k) == 32
        assert url not in repr(v)
