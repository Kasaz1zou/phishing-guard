"""フィッシングURLを自動で集める（GitHub Actions から毎日・毎月実行する）

ソース:
  1. JPCERT/CC phishurl-list … 日本で報告されたフィッシングURL（毎月公開、2019年〜）
     https://github.com/JPCERTCC/phishurl-list
     → data/phishing/jpcert/YYYYMM.csv にそのまま保存（.gitignore 済み。いつでも取り直せる）
  2. OpenPhish コミュニティフィード … 世界のフィッシングURL（12時間ごとに更新、過去分は公開されない）
     → data/phishing/openphish/YYYY-MM.csv に「無害化」して追記（過去分が消えるのでリポジトリに残す）
  3. PhishTank … 世界中の利用者が報告し、確認済みになったフィッシングURL（今オンラインのもの、約4万件）
     https://phishtank.org/
     → data/phishing/phishtank/YYYY-MM.csv に「無害化」して追記（報告日時つき）

使い方:
  python ml/collect_phishing.py           … 両方
  python ml/collect_phishing.py jpcert    … JPCERT/CC だけ
  python ml/collect_phishing.py openphish … OpenPhish と PhishTank（毎日）
"""
import csv, datetime as dt, sys, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JP_DIR = ROOT / "data" / "phishing" / "jpcert"
OP_DIR = ROOT / "data" / "phishing" / "openphish"
JP_RAW = "https://raw.githubusercontent.com/JPCERTCC/phishurl-list/main/{y}/{y}{m:02d}.csv"
OP_FEED = "https://openphish.com/feed.txt"
PT_DIR = ROOT / "data" / "phishing" / "phishtank"
PT_FEED = "https://data.phishtank.com/data/online-valid.csv"


def defang(u):
    return u.replace("http", "hxxp", 1).replace(".", "[.]")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "phishing-guard-research"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "ignore")


def collect_jpcert(start=(2019, 1)):
    JP_DIR.mkdir(parents=True, exist_ok=True)
    today = dt.date.today()
    y, m = start
    new = 0
    while (y, m) <= (today.year, today.month):
        path = JP_DIR / f"{y}{m:02d}.csv"
        # 過去の月は一度取れば変わらない。直近2か月は追記されることがあるので取り直す
        recent = (today.year * 12 + today.month) - (y * 12 + m) <= 2
        if not path.exists() or recent:
            try:
                path.write_text(get(JP_RAW.format(y=y, m=m)), encoding="utf-8")
                new += 1
            except urllib.error.HTTPError as e:
                if e.code != 404:  # 404 = まだ公開されていない月
                    raise
        m += 1
        if m == 13:
            y, m = y + 1, 1
    files = sorted(JP_DIR.glob("*.csv"))
    total = sum(max(0, len(f.read_text(encoding="utf-8").splitlines()) - 1) for f in files)
    print(f"JPCERT/CC: {len(files)} か月分（{total:,} 件）、今回取得 {new} ファイル")


def collect_openphish():
    OP_DIR.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    path = OP_DIR / f"{now:%Y-%m}.csv"
    seen = set()
    if path.exists():
        seen = {row[1] for row in csv.reader(path.open(encoding="utf-8"))}
    urls = [u.strip() for u in get(OP_FEED).splitlines() if u.strip().startswith("http")]
    added = [u for u in urls if defang(u) not in seen]
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["collected_at", "url"])
        for u in added:
            w.writerow([now.isoformat(timespec="minutes"), defang(u)])
    print(f"OpenPhish: {len(urls)} 件中 {len(added)} 件が新規 → {path.relative_to(ROOT)}")


def collect_phishtank():
    PT_DIR.mkdir(parents=True, exist_ok=True)
    seen = set()
    for f in PT_DIR.glob("*.csv"):
        seen |= {r["url"] for r in csv.DictReader(f.open(encoding="utf-8"))}
    rows = [r for r in csv.DictReader(get(PT_FEED).splitlines())
            if r.get("verified") == "yes" and r.get("url", "").startswith("http")]
    added = [r for r in rows if defang(r["url"]) not in seen]
    path = PT_DIR / f"{dt.datetime.now(dt.timezone.utc):%Y-%m}.csv"
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["submitted_at", "url", "target"])
        for r in added:
            w.writerow([r["submission_time"][:16], defang(r["url"]), r.get("target", "")])
    print(f"PhishTank: {len(rows):,} 件中 {len(added):,} 件が新規 → {path.relative_to(ROOT)}")


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "jpcert"):
        collect_jpcert()
    if which in ("all", "openphish"):
        collect_openphish()
        try:
            collect_phishtank()
        except Exception as e:  # PhishTank が落ちていても OpenPhish の収集は続ける
            print(f"PhishTank: 取得できませんでした（{e}）")
