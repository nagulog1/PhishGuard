from phishguard.features import FEATURE_NAMES, extract, extract_vector, parse_url


def test_vector_matches_names():
    assert len(extract_vector("https://example.com/a?b=c")) == len(FEATURE_NAMES)


def test_scheme_and_trailing_slash_do_not_change_features():
    a = extract("https://example.com/")
    b = extract("example.com")
    c = extract("http://EXAMPLE.com")
    assert a == b == c


def test_ip_host_and_at_sign():
    f = extract("http://192.168.10.5/login")
    assert f["has_ip_host"] == 1.0
    assert extract("http://user@evil.example/")["has_at"] == 1.0
    assert extract("http://0x7f000001/")["has_ip_host"] == 1.0


def test_registered_domain_uses_public_suffix():
    p = parse_url("https://a.b.example.co.uk/x")
    assert p.registered_domain == "example.co.uk"
    assert p.subdomain == "a.b"


def test_brand_outside_domain():
    assert extract("http://paypal.com.secure-login.xyz/")["brand_outside_domain"] == 1.0
    assert extract("https://www.paypal.com/signin")["brand_outside_domain"] == 0.0
    assert extract("http://paypal-verify.com/")["brand_in_domain_not_exact"] == 1.0


def test_keywords_tld_punycode_shortener():
    f = extract("http://xn--pple-43d.top/verify/account")
    assert f["n_sus_keywords"] >= 2
    assert f["sus_tld"] == 1.0
    assert f["has_punycode"] == 1.0
    assert extract("https://bit.ly/abc")["is_shortener"] == 1.0


def test_garbage_input_does_not_crash():
    for u in ["", "   ", "http://", "::::", "http://[::1]:8080/x", "a" * 5000, "http://例え.jp/パス"]:
        extract(u)


def test_leading_www_does_not_change_features():
    assert extract("https://www.example.com/a/b") == extract("example.com/a/b")
