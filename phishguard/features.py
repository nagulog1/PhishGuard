"""URL lexical feature extraction.

Works on the URL *string only*. Nothing here resolves DNS, opens a socket or
fetches a page, so it is safe to run on live phishing URLs.

The same code is used for training and by the API, so the features the model
sees in production are exactly the ones it was trained on.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# Offline: use the public suffix snapshot bundled with tldextract, never fetch it.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_KEYWORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account",
    "secure", "security", "update", "confirm", "password", "passwd", "banking",
    "webscr", "ebayisapi", "wallet", "billing", "unlock", "suspend", "suspended",
    "authenticate", "auth", "recover", "validate", "support", "service", "alert",
    "invoice", "payment", "refund", "token", "session", "credential", "customer",
)

# Brands that phishing kits commonly impersonate (global + the Japanese brands
# heavily represented in the JPCERT feed). Used only as substrings of the URL.
BRANDS = (
    "paypal", "apple", "icloud", "appleid", "amazon", "microsoft", "office365",
    "outlook", "hotmail", "live", "onedrive", "sharepoint", "netflix", "facebook",
    "instagram", "whatsapp", "google", "gmail", "yahoo", "ebay", "dhl", "fedex",
    "usps", "ups", "chase", "wellsfargo", "bankofamerica", "citi", "hsbc",
    "santander", "barclays", "coinbase", "binance", "metamask", "steam", "adobe",
    "dropbox", "docusign", "linkedin", "twitter", "telegram", "irs", "hmrc",
    "mercari", "rakuten", "aeon", "smbc", "mufg", "mizuho", "jcb", "docomo",
    "softbank", "sagawa", "yamato", "japanpost", "jppost", "saisoncard", "epos",
    "orico", "nta", "etc", "amex", "visa", "mastercard",
)

# Most-abused TLDs (public lists such as Spamhaus / Interisle reports).
SUSPICIOUS_TLDS = frozenset((
    "top", "xyz", "cn", "shop", "icu", "buzz", "cyou", "rest", "cfd", "sbs",
    "bond", "click", "link", "work", "live", "online", "site", "store", "vip",
    "club", "fun", "monster", "quest", "support", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "life", "ru", "su", "win", "loan", "kim", "men", "gdn", "bid",
))

SHORTENERS = frozenset((
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "lnkd.in",
    "s.id", "v.gd", "bl.ink", "short.io", "qrco.de",
))

RISKY_EXT = (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".exe", ".zip", ".apk", ".scr")
_VOWELS = set("aeiou")
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxyz]+")
_TOKEN_SPLIT = re.compile(r"[/\.\?=&\-_:~%+@#]+")

FEATURE_NAMES = (
    "url_len", "host_len", "path_len", "query_len",
    "n_dots_host", "n_hyphens_host", "n_subdomains", "n_digits_host",
    "has_ip_host", "has_at", "has_port", "has_double_slash_path",
    "path_depth", "n_query_params", "n_special", "digit_ratio",
    "domain_entropy", "url_entropy", "n_sus_keywords", "brand_outside_domain",
    "brand_in_domain_not_exact", "sus_tld", "is_shortener", "has_punycode",
    "tld_len", "longest_token", "domain_label_len", "max_consonant_run",
    "vowel_ratio_domain", "domain_has_digit", "risky_extension", "https_token",
    "has_tilde", "n_hyphens_path", "non_ascii",
)


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    normalized: str  # scheme-less, lowercased host, no trailing "/" on bare hosts
    host: str
    path: str
    query: str
    port: str
    userinfo: bool
    subdomain: str
    domain: str
    suffix: str

    @property
    def registered_domain(self) -> str:
        if self.suffix:
            return f"{self.domain}.{self.suffix}"
        return self.domain or self.host


def parse_url(url: str) -> ParsedURL:
    """Parse a URL string. Accepts URLs with or without a scheme."""
    raw = (url or "").strip()
    s = raw
    if "://" not in s[:12]:
        s = "http://" + s
    parts = urlsplit(s)
    netloc = parts.netloc
    userinfo = "@" in netloc
    hostport = netloc.rsplit("@", 1)[-1]
    port = ""
    host = hostport
    if hostport.startswith("["):  # IPv6 literal
        end = hostport.find("]")
        host = hostport[1:end] if end > 0 else hostport
        rest = hostport[end + 1:] if end > 0 else ""
        port = rest[1:] if rest.startswith(":") else ""
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    host = host.lower().rstrip(".")
    path = parts.path or ""
    if path == "/":  # "example.com/" and "example.com" are the same page
        path = ""
    query = parts.query or ""
    ext = _EXTRACT(host)
    # Some sources list "www.example.com", others "example.com" for the same site;
    # drop a leading "www." so that this source artifact cannot be learned.
    bare = host[4:] if host.startswith("www.") else host
    normalized = bare + (f":{port}" if port else "") + path + (f"?{query}" if query else "")
    return ParsedURL(raw, normalized, host, path, query, port, userinfo,
                     ext.subdomain, ext.domain, ext.suffix)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # hex / integer encoded IPv4 such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host))


def extract(url: str) -> dict[str, float]:
    p = parse_url(url)
    u = p.normalized.lower()
    host = p.host[4:] if p.host.startswith("www.") else p.host
    sub = p.subdomain.lower()
    sub_no_www = re.sub(r"^www\d?\.?", "", sub)
    dom = p.domain.lower()
    path_q = (p.path + ("?" + p.query if p.query else "")).lower()
    outside = sub_no_www + " " + path_q  # everything except the registered domain

    brand_outside = any(b in outside for b in BRANDS if len(b) >= 4) and not any(
        dom == b for b in BRANDS)
    brand_in_dom = any(b in dom and dom != b for b in BRANDS if len(b) >= 5)

    runs = _CONSONANT_RUN.findall(dom)
    letters = [c for c in dom if c.isalpha()]
    tokens = [t for t in _TOKEN_SPLIT.split(u) if t]
    digits = sum(c.isdigit() for c in u)

    f = {
        "url_len": len(u),
        "host_len": len(host),
        "path_len": len(p.path),
        "query_len": len(p.query),
        "n_dots_host": host.count("."),
        "n_hyphens_host": host.count("-"),
        "n_subdomains": len([x for x in sub_no_www.split(".") if x]),
        "n_digits_host": sum(c.isdigit() for c in host),
        "has_ip_host": float(_is_ip(host)),
        "has_at": float(p.userinfo or "@" in path_q),
        "has_port": float(bool(p.port)),
        "has_double_slash_path": float("//" in p.path),
        "path_depth": len([x for x in p.path.split("/") if x]),
        "n_query_params": len([x for x in p.query.split("&") if x]),
        "n_special": sum(u.count(c) for c in "%=&~_+!*,;$"),
        "digit_ratio": digits / max(len(u), 1),
        "domain_entropy": _entropy(dom),
        "url_entropy": _entropy(u),
        "n_sus_keywords": sum(k in u for k in SUSPICIOUS_KEYWORDS),
        "brand_outside_domain": float(brand_outside),
        "brand_in_domain_not_exact": float(brand_in_dom),
        "sus_tld": float(p.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "is_shortener": float(p.registered_domain in SHORTENERS),
        "has_punycode": float("xn--" in host),
        "tld_len": len(p.suffix),
        "longest_token": max((len(t) for t in tokens), default=0),
        "domain_label_len": len(dom),
        "max_consonant_run": max((len(r) for r in runs), default=0),
        "vowel_ratio_domain": (sum(c in _VOWELS for c in letters) / len(letters)) if letters else 0.0,
        "domain_has_digit": float(any(c.isdigit() for c in dom)),
        "risky_extension": float(p.path.lower().endswith(RISKY_EXT)),
        "https_token": float("https" in (sub + path_q) or "http" in path_q),
        "has_tilde": float("~" in u),
        "n_hyphens_path": p.path.count("-"),
        "non_ascii": float(any(ord(c) > 127 for c in u)),
    }
    return f


def extract_vector(url: str) -> list[float]:
    f = extract(url)
    return [float(f[n]) for n in FEATURE_NAMES]
