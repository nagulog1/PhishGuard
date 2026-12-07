# PhishGuard

```mermaid
flowchart LR
    subgraph Browser["Chrome extension (Manifest V3)"]
        NAV["Page navigation<br/>webNavigation.onBeforeNavigate"]
        HOVER["Link hover<br/>content.js, 350 ms delay"]
        SW["Service worker<br/>background.js<br/>local cache, 30 min"]
        BADGE["Toolbar badge<br/>green OK / amber ! / red !!"]
        TIP["Hover tooltip<br/>verdict + reasons"]
        WARN["Warning page<br/>warning.html"]
        ALLOW["Allow once<br/>session storage, 1 min"]
    end

    subgraph API["FastAPI service (api/main.py)"]
        CHECK["POST /check"]
        CACHE[("In-memory TTL cache<br/>salted SHA-256 keys<br/>50k entries, 1 h")]
        AL{"Allowlist?<br/>CrUX top-1000"}
        FE["Feature extraction<br/>35 lexical URL features<br/>string only, no fetch"]
        XGB["XGBoost model<br/>phishguard.json"]
        THR{"Thresholds<br/>amber 0.744 / red 0.957"}
        WHY["Top 3 reasons<br/>SHAP contributions"]
    end

    NAV --> SW
    HOVER -->|"runtime message"| SW
    SW -->|"POST {url}"| CHECK
    CHECK --> CACHE
    CACHE -->|"hit"| SW
    CACHE -->|"miss"| AL
    AL -->|"yes: safe"| SW
    AL -->|"no"| FE --> XGB --> THR --> WHY
    WHY -->|"verdict, score, reasons"| SW
    SW --> BADGE
    SW --> TIP
    SW -->|"red"| WARN
    WARN -->|"user clicks"| ALLOW --> NAV
```

PhishGuard warns you before you click a phishing link. A Chrome extension asks a small FastAPI
service whether a URL looks like phishing and shows a green, amber or red badge. Hovering a link
shows the verdict next to it, and pages the model is confident about get a warning screen before
they load, with an **Allow once** button.

## How the model is built

The model is built offline, and the API only loads the saved files:

```mermaid
flowchart LR
    RAW["Public URL lists<br/>JPCERT, PhishTank, ISCX,<br/>Kaggle, Chrome UX top 1M"] --> BUILD["build_dataset.py<br/>dedupe, normalize"]
    BUILD --> SPLIT["Split<br/>phishing by date<br/>legit by domain<br/>top-10k held out"]
    SPLIT --> TRAIN["train.py<br/>LogReg, RandomForest, XGBoost"]
    TRAIN -->|"best on validation"| MODEL[("models/phishguard.json<br/>+ phishguard_meta.json")]
    TRAIN -->|"tune on validation"| MODEL
    MODEL --> EVAL["evaluate.py<br/>test, fresh feed,<br/>top-10k false alarms, latency"]
    CRUX["CrUX top 1000"] --> ALB["build_allowlist.py"] --> ALLOWF[("models/allowlist.txt")]
    MODEL --> SERVE["FastAPI /check"]
    ALLOWF --> SERVE
```

Nothing in either path opens or fetches a URL: features come from the URL text alone, and the API
keeps no copy of the URLs it checks.

> **Demo GIF:** _todo — record with a real browser (see [Recording the demo](#recording-the-demo))._

## Results (measured, not estimated)

All numbers come from `reports/eval_metrics.json`, produced by `scripts/evaluate.py` on data the
model never saw. "Red" is the threshold that triggers the warning page; "amber" is badge-only.

| Held-out test (2025-01 → 2026-09 phishing, unseen domains) | Precision | Recall | False-positive rate |
|---|---|---|---|
| **Red (warning page), threshold 0.957** | **99.4%** | **63.9%** | 0.54% |
| Amber or red (badge), threshold 0.744 | 96.6% | 78.2% | 3.6% |
| Default 0.5 (for comparison) | 92.9% | 86.0% | 8.8% |

ROC-AUC 0.959, PR-AUC 0.971 · 57,856 phishing and 43,396 legitimate URLs.

| Other checks | Result |
|---|---|
| False alarms (red) on Chrome UX Report top-10k sites, model only | 0.53% (53 of 10,000) |
| …with the allowlist | 0.44% (44 of 10,000) |
| Amber-or-red on top-10k sites, with allowlist | 3.3% |
| Recall (red) on a different feed, Phishing.Database, 20,000 unseen domains | 46.8% (65.8% amber or red) |
| Precision (red) if only 1% of checked URLs were phishing | 54% |
| Added latency, uncached `/check` round trip on localhost | p50 8.6 ms, p95 11.3 ms |
| Added latency, cached `/check` round trip | p50 1.6 ms, p95 2.1 ms |
| Model inference alone (features + XGBoost + reasons) | p50 6.0 ms, p95 9.1 ms |

Model comparison on the same test split (`reports/train_metrics.json`):

| Model | Precision @0.5 | Recall @0.5 | PR-AUC | Recall at red (val FPR ≤ 0.5%) | Top-10k false alarms at red |
|---|---|---|---|---|---|
| Logistic regression (baseline) | 91.2% | 74.3% | 0.922 | 38.1% | 0.69% |
| Random forest | 93.8% | 84.1% | 0.966 | 43.5% | 0.50% |
| **XGBoost (shipped)** | 92.9% | 86.0% | 0.971 | **63.9%** | 0.53% |

**Resume bullet:** Built PhishGuard, a Chrome extension and FastAPI service that flags phishing URLs
with an XGBoost classifier on 35 URL features (99.4% precision, 63.9% recall on a time- and
domain-held-out set of 101k URLs; 0.5% false alarms on the top 10k sites; ~9 ms added latency per
page, ~2 ms cached).

## How the data was split

A random row split would put URLs from the same phishing domain or campaign in both train and test,
which inflates scores. PhishGuard does not split randomly:

* **Phishing URLs are split by time** using their first-seen date: train before 2024-07-01,
  validation 2024-07 → 2024-12, test 2025-01 → 2026-09.
* **Legitimate URLs are split by registered domain** (stable hash of `example.co.uk`): 70% train,
  10% validation, 20% test. All pages of a site land in the same split.
* **No registered domain appears in more than one split.** Validation and test URLs whose domain
  occurs in train were dropped (1,913 and 3,394 URLs).
* **The Chrome UX Report top-10k origins are held out entirely** as the false-alarm set, and their
  domains are removed from training, so the top-sites number is not memorised.
* **Thresholds are tuned on validation only**: red is the highest-recall threshold with validation
  false-positive rate ≤ 0.5%, amber with ≤ 3%. The test set was not used to pick anything.

`reports/split_summary.csv` lists the size, domain count and date range of every split and source.

### Datasets (URL strings only)

| Source | Label | Used for |
|---|---|---|
| [JPCERT/CC phishurl-list](https://github.com/JPCERTCC/phishurl-list), 2019-01 → 2026-09, dated | phishing | train / val / test by date |
| PhishTank verified dump (2008 → 2020), via a GitHub mirror | phishing | train |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active links | phishing | separate "fresh" test only |
| ISCX-URL2016 benign list, Kaggle malicious-URL dataset "good" rows | legitimate | train / val / test by domain |
| [Chrome UX Report top 1M](https://github.com/zakird/crux-top-lists) (current month) | legitimate | ranks > 10k: train / val / test; top 10k: false-alarm test |

`scripts/download_data.sh` fetches these lists. **Nothing in this project visits a URL from them**:
features are computed from the string alone, with an offline public-suffix list.

## Read this before trusting the numbers

* **Public datasets are easy, and real links are harder.** Random splits of public phishing datasets
  routinely reach ~99% accuracy. An earlier run of this project scored higher too, until a
  test caught that `example.com/` and `example.com` produced different features: phishing feeds list
  URLs with a trailing slash and `www.` differently from the top-sites list, and the model was partly
  learning which list a URL came from. Both are now normalised. Some source artifacts surely remain
  (the legitimate URL sets are older than the phishing feeds).
* **Recall decays over time.** Recall at red falls from ~67% in early 2025 to 29–54% in mid-2026, and
  is 47% on a different feed. Phishing changes; the model needs retraining on fresh feeds.
* **Precision depends on how rare phishing is.** The test set is ~57% phishing. If 1 in 100 checked
  URLs were phishing, the same 0.54% false-positive rate would make precision about 54%. That is why
  the warning page uses the strict red threshold and amber is only a badge.
* **The "false alarms" on popular sites are partly debatable.** The top-10k list contains some
  scam-looking `.xyz`/`.vip` domains next to real sites. Real misses include several `.ru` portals,
  because `.ru` is on the abused-TLD list and common in the phishing feeds.
* **The JPCERT feed is Japan-heavy** (brands such as SMBC, Mercari, Rakuten), so the model is
  strongest on that style of phishing.
* **Domain age is not used.** It needs WHOIS/RDAP lookups per URL, which would add latency and send
  the domain to a third party. It is the most promising next feature.
* URL-only models cannot see page content, so a clean-looking URL on a compromised legitimate site
  will pass.

## Privacy

* The extension checks a URL only when you open a page or hover a link; it never uploads history.
* The API writes no URL to disk or logs (run with `--no-access-log`; request bodies are never logged).
* The API cache is in memory only, bounded (50k entries) and expires after an hour. It is keyed by a
  salted SHA-256 of the URL with a random per-process salt, and stores only the verdict.
* `localhost`, `chrome://`, `file:` and similar URLs are never sent.

## Run it

Run the commands from the repository's top folder (the one that contains `api/` and `models/`).

```bash
pip install -r requirements.txt
uvicorn api.main:app --port 8000 --no-access-log
curl -s localhost:8000/check -H 'content-type: application/json' \
     -d '{"url":"http://paypal.com.account-verify.secure-login.top/webscr/signin.php"}'
```

```json
{"verdict":"phishing","score":1.0,"reasons":[
  {"feature":"n_sus_keywords","text":"Contains phishing keywords such as 'login' or 'verify' (6)","weight":3.828},
  {"feature":"sus_tld","text":"Uses a top-level domain often abused for phishing","weight":2.866},
  {"feature":"brand_outside_domain","text":"Mentions a well-known brand outside its real domain","weight":1.818}],
 "allowlisted":false,"cached":false,"model_version":"xgboost-20261206","latency_ms":6.4}
```

On Windows (Command Prompt):

```bat
cd %USERPROFILE%\Downloads\PhishGuard-main
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn api.main:app --port 8000 --no-access-log
```

Then open http://127.0.0.1:8000/health in a browser; it should say `"status":"ok"`.

The model is saved in XGBoost's own JSON format (`models/phishguard.json`) with a checksum in
`models/phishguard_meta.json`, so it loads on any OS and any XGBoost 2.x or later. If the file is
damaged, the API says so at startup instead of failing with an XGBoost error.

Reasons are the features with the largest positive SHAP contributions for that URL (XGBoost
`pred_contribs`), translated to plain English.

### Install the extension (unpacked)

1. Start the API as above (the extension talks to `http://127.0.0.1:8000` by default).
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and pick the
   `extension/` folder.
3. Browse: the toolbar badge shows **OK** (green), **!** (amber) or **!!** (red). Hover a link for a
   tooltip. To change the API address, use the extension's **Settings** page (an HTTPS host is
   requested as an optional permission).

The extension checks on `webNavigation.onBeforeNavigate` and redirects red pages to `warning.html`.
Manifest V3 cannot hold a request open while waiting for an API, so a page can begin loading for the
few milliseconds the check takes; cached checks are ~2 ms.

### Rebuild everything

```bash
bash scripts/download_data.sh data/raw          # URL lists only
python scripts/build_dataset.py data/raw data/processed
python scripts/train.py data/processed           # LR, RF, XGBoost; saves models/phishguard.json + phishguard_meta.json
python scripts/build_allowlist.py                 # CrUX top-1000 minus user-content hosts
python scripts/evaluate.py data/processed        # writes reports/eval_metrics.json
pytest
```

Training takes about a minute on 4 CPU cores.

### Allowlist

`models/allowlist.txt` holds the registered domains of the CrUX top-1000 origins, minus domains where
anyone can publish pages (Google Sites/Docs, GitHub Pages, Firebase, SharePoint, Weebly, Wix,
Vercel, Netlify, cloud storage and others), plus a few first-party login hosts. It is
popularity-based, not a safety rating: edit it to suit you.

### Recording the demo

A demo GIF needs a real browser. Load the extension, start the API, then record (for example with
ScreenToGif or Kap): a normal site showing a green badge, hovering a link to show the tooltip, and
the warning page with **Allow once**. For the red case, use a made-up URL on a non-resolving
domain such as `http://paypal.com.account-verify.secure-login.top/webscr/signin.php` (do not use a
live phishing URL). Save it as `docs/demo.gif` and replace the todo line at the top.

## Layout

```
phishguard/features.py   URL parsing and the 35 features (shared by training and the API)
phishguard/model.py      loads the model (XGBoost JSON + checksum), thresholds, reasons, allowlist
api/main.py              FastAPI /check and /health, in-memory TTL cache
extension/               Manifest V3 extension (service worker, hover tooltip, warning page, popup, settings)
scripts/                 download, build dataset and splits, train, allowlist, evaluate
reports/                 measured metrics (JSON) and split summary
tests/                   feature and API tests
```
