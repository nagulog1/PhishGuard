#!/usr/bin/env bash
# Downloads public URL *lists* (text/CSV). It never visits any of the URLs in them.
set -euo pipefail
RAW="${1:-data/raw}"
mkdir -p "$RAW"/{jpcert,phishtank,pdb,benign,crux}
GH=https://raw.githubusercontent.com

echo "JPCERT/CC phishing URL list (dated, 2019-present)"
for y in $(seq 2019 "$(date +%Y)"); do
  for m in 01 02 03 04 05 06 07 08 09 10 11 12; do
    f="$RAW/jpcert/$y$m.csv"
    [ -s "$f" ] && continue
    code=$(curl -sS -o "$f" -w "%{http_code}" "$GH/JPCERTCC/phishurl-list/main/$y/$y$m.csv" || true)
    [ "$code" = 200 ] || rm -f "$f"
  done
done

echo "PhishTank verified dump (2008-2020 snapshot mirrored on GitHub)"
curl -sS -o "$RAW/phishtank/online-valid.csv" \
  "$GH/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/2.online-valid.csv"

echo "Phishing.Database active links (undated, used only as a separate fresh test)"
curl -sS -o "$RAW/pdb/phishing-links-ACTIVE.txt" \
  "$GH/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"

echo "Benign URLs: ISCX-URL2016 benign list + Kaggle malicious-URL 'good' rows"
curl -sS -o "$RAW/benign/iscx_benign.csv" \
  "$GH/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/1.Benign_list_big_final.csv"
curl -sS -o "$RAW/benign/faizann24.csv" \
  "$GH/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv"

echo "Chrome UX Report top 1M origins"
curl -sS -o "$RAW/crux/current.csv.gz" "$GH/zakird/crux-top-lists/main/data/global/current.csv.gz"
echo done
