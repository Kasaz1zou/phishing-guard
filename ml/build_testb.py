"""再現性の確認用に、2つ目の評価データ（テストB、1000件）を作る。

テストA（data/dataset-1000.csv）と同じ作り方・同じ内訳で、URLは全部入れ替える。
  フィッシング … 海外250（PhishTank に 2026-12-10 以降に報告）・日本250（JPCERT/CC 2026年8〜9月）
  正規サイト   … .jp 250・.jp以外 250（data/legit/legit_urls.csv）
  ※ これまでの評価データ（dataset.csv / dataset-jp.csv / dataset-2026-12-16.csv / dataset-1000.csv）と
    同じ登録ドメインは使わない。1つの登録ドメインから1件だけ。
使い方: python ml/build_testb.py → data/dataset-testB.csv
"""
import csv, random, sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_top_domains import registered_domain  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "dataset-testB.csv"
PREV = ["dataset.csv", "dataset-jp.csv", "dataset-2026-12-16.csv", "dataset-1000.csv"]
N = 250
refang = lambda u: u.replace("hxxp", "http").replace("[.]", ".")
defang = lambda u: u.replace("http", "hxxp", 1).replace(".", "[.]")


def dom(u):
    return registered_domain((urlsplit(u).hostname or "").lower())


used = {dom(refang(r["url"])) for f in PREV for r in csv.DictReader((ROOT / "data" / f).open(encoding="utf-8"))}


def pick(urls, n, seed):
    """登録ドメインごとに1件だけ残し、これまで使ったドメインを除いて n 件を選ぶ"""
    by = {}
    for u in urls:
        d = dom(u)
        if d and d not in used and d not in by:
            by[d] = u
    keys = sorted(by)
    random.Random(seed).shuffle(keys)
    if len(keys) < n:
        raise SystemExit(f"候補が足りません（{len(keys)} 件）")
    chosen = [by[k] for k in keys[:n]]
    used.update(keys[:n])
    return chosen


pt = [refang(r["url"]) for f in sorted((ROOT / "data/phishing/phishtank").glob("*.csv"))
      for r in csv.DictReader(f.open(encoding="utf-8")) if r["submitted_at"] >= "2026-12-10"]
jp = [r["URL"] for m in ("202608", "202609")
      for r in csv.DictReader((ROOT / f"data/phishing/jpcert/{m}.csv").open(encoding="utf-8"))]
legit = [r["url"] for r in csv.DictReader((ROOT / "data/legit/legit_urls.csv").open(encoding="utf-8"))]
lg_jp = [u for u in legit if dom(u).endswith(".jp")]
lg_ot = [u for u in legit if not dom(u).endswith(".jp")]

rows = [(u, "phishing", "海外", "PhishTank 2026-12-10以降に報告") for u in pick(pt, N, 11)]
rows += [(u, "phishing", "日本", "JPCERT/CC 2026-08〜09") for u in pick(jp, N, 12)]
rows += [(u, "legitimate", "日本", "正規サイト（.jp）") for u in pick(lg_jp, N, 13)]
rows += [(u, "legitimate", "海外", "正規サイト（.jp以外）") for u in pick(lg_ot, N, 14)]
with OUT.open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["url", "label", "region", "source"])
    w.writerows((defang(u), *rest) for u, *rest in rows)
print(f"{OUT.name}: {len(rows)} 件")
