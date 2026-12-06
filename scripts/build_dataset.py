"""Build the labelled URL table and assign train / val / test splits.

Split method (no random row split):
  * Phishing URLs are split by TIME using their first-seen date:
      train  < 2024-07-01   val  2024-07-01 .. 2024-12-31   test >= 2025-01-01
  * Legitimate URLs have no dates, so they are split by REGISTERED DOMAIN
    (stable hash of e.g. "example.co.uk"): 70% train, 10% val, 20% test.
  * Every val/test URL whose registered domain occurs anywhere in train is
    dropped (and test URLs whose domain is in val), so no domain is shared
    across splits.
  * The Chrome UX Report top-10k origins are held out completely as the
    false-alarm set, and their registered domains are removed from all other
    splits.
  * Phishing.Database (undated, different source) becomes a separate
    "fresh" test set, also domain-disjoint from train/val.

Usage: python scripts/build_dataset.py data/raw data/processed
"""
from __future__ import annotations

import glob
import hashlib
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishguard.features import parse_url  # noqa: E402

SEED = 7
TRAIN_END = pd.Timestamp("2024-07-01")
VAL_END = pd.Timestamp("2025-01-01")


def dom_bucket(d: str) -> int:
    return int(hashlib.sha1(d.encode()).hexdigest(), 16) % 10


def load(raw: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    parts = []
    jp = pd.concat([pd.read_csv(f) for f in sorted(glob.glob(f"{raw}/jpcert/*.csv"))])
    parts.append(pd.DataFrame({"url": jp["URL"], "label": 1, "source": "jpcert",
                               "date": pd.to_datetime(jp["date"], format="%Y/%m/%d %H:%M:%S", errors="coerce")}))
    pt = pd.read_csv(f"{raw}/phishtank/online-valid.csv")
    parts.append(pd.DataFrame({"url": pt["url"], "label": 1, "source": "phishtank",
                               "date": pd.to_datetime(pt["submission_time"], utc=True).dt.tz_localize(None)}))
    iscx = pd.read_csv(f"{raw}/benign/iscx_benign.csv", header=None, names=["url"])
    parts.append(pd.DataFrame({"url": iscx["url"], "label": 0, "source": "iscx_benign", "date": pd.NaT}))
    fz = pd.read_csv(f"{raw}/benign/faizann24.csv")
    fz = fz[fz["label"] == "good"].sample(150_000, random_state=SEED)
    parts.append(pd.DataFrame({"url": fz["url"], "label": 0, "source": "kaggle_good", "date": pd.NaT}))

    crux = pd.read_csv(f"{raw}/crux/current.csv.gz")
    popular = crux[crux["rank"] <= 10_000].copy()
    rest = crux[crux["rank"] > 10_000]
    crux_legit = pd.concat([
        rest[rest["rank"] <= 100_000].sample(30_000, random_state=SEED),
        rest[rest["rank"] > 100_000].sample(60_000, random_state=SEED),
    ])
    parts.append(pd.DataFrame({"url": crux_legit["origin"], "label": 0, "source": "crux_tail", "date": pd.NaT}))
    main = pd.concat(parts, ignore_index=True)

    pdb = pd.read_csv(f"{raw}/pdb/phishing-links-ACTIVE.txt", header=None, names=["url"],
                      sep="\t", quoting=3, on_bad_lines="skip")
    pdb = pdb[pdb["url"].str.match(r"^https?://", na=False)]
    fresh = pd.DataFrame({"url": pdb["url"], "label": 1, "source": "phishing_database", "date": pd.NaT})
    pop = pd.DataFrame({"url": popular["origin"], "label": 0, "source": "crux_top10k",
                        "date": pd.NaT, "rank": popular["rank"]})
    return main, fresh, pop


def annotate(df: pd.DataFrame) -> pd.DataFrame:
    df = df.dropna(subset=["url"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    parsed = [parse_url(u) for u in df["url"]]
    df["norm"] = [p.normalized for p in parsed]
    df["reg_domain"] = [p.registered_domain for p in parsed]
    df = df[df["reg_domain"].str.len() > 0]
    return df


def main(raw: str, out: str) -> None:
    os.makedirs(out, exist_ok=True)
    main_df, fresh, pop = load(raw)
    main_df, fresh, pop = annotate(main_df), annotate(fresh), annotate(pop)

    # de-duplicate on normalized URL; drop URLs that carry both labels
    lab = main_df.groupby("norm")["label"].nunique()
    main_df = main_df[~main_df["norm"].isin(lab[lab > 1].index)]
    main_df = main_df.sort_values("date").drop_duplicates("norm", keep="first")

    popular_domains = set(pop["reg_domain"])
    main_df = main_df[~main_df["reg_domain"].isin(popular_domains)]

    phish = main_df["label"] == 1
    split = pd.Series("train", index=main_df.index)
    split[phish & (main_df["date"] >= TRAIN_END)] = "val"
    split[phish & (main_df["date"] >= VAL_END)] = "test"
    b = main_df["reg_domain"].map(dom_bucket)
    split[~phish & b.isin([0, 1])] = "test"
    split[~phish & (b == 2)] = "val"
    split[phish & main_df["date"].isna()] = "drop"
    main_df["split"] = split
    main_df = main_df[main_df["split"] != "drop"]

    train_domains = set(main_df.loc[main_df["split"] == "train", "reg_domain"])
    val_domains = set(main_df.loc[(main_df["split"] == "val") & ~main_df["reg_domain"].isin(train_domains), "reg_domain"])
    leak_val = (main_df["split"] == "val") & main_df["reg_domain"].isin(train_domains)
    leak_test = (main_df["split"] == "test") & main_df["reg_domain"].isin(train_domains | val_domains)
    print(f"dropped for domain overlap: val={leak_val.sum()} test={leak_test.sum()}")
    main_df = main_df[~(leak_val | leak_test)]

    seen = set(main_df.loc[main_df["split"].isin(["train", "val"]), "reg_domain"]) | popular_domains
    fresh = fresh[~fresh["reg_domain"].isin(seen) & ~fresh["norm"].isin(set(main_df["norm"]))]
    fresh = fresh.drop_duplicates("norm")
    # one URL per registered domain keeps the fresh set from being dominated by a few hosts
    fresh = fresh.sample(frac=1, random_state=SEED).drop_duplicates("reg_domain").head(20_000)
    fresh["split"] = "fresh"
    pop["split"] = "popular"

    cols = ["url", "norm", "label", "source", "date", "reg_domain", "split"]
    allrows = pd.concat([main_df[cols], fresh[cols], pop[cols + ["rank"]]], ignore_index=True)
    allrows.to_csv(f"{out}/urls.csv.gz", index=False)
    summary = allrows.groupby(["split", "source", "label"]).agg(
        n=("url", "size"), domains=("reg_domain", "nunique"),
        first=("date", "min"), last=("date", "max"))
    print(summary.to_string())
    summary.to_csv(f"{out}/split_summary.csv")


if __name__ == "__main__":
    main(*(sys.argv[1:3] if len(sys.argv) >= 3 else ("data/raw", "data/processed")))
