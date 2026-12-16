"""評価データの全URLを Gemini に聞いて保存する（本番と同じ中継サーバー経由）

使い方: python ml/ask_gemini.py data/dataset-2026-12-16.csv
  → results/gemini-proxy-cache.json に { URL: {verdict, confidence, ..., seconds} } を追記保存
  6.5秒ごとに1件ずつ送る（1分に約9件。400件で約45分）。1分の上限に当たったら1分待つ
  Gemini が混んでいる（503）ときは5秒待って聞き直す
"""
import csv, json, sys, time, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = "https://phishing-guard-gemini.kasaz1zou.workers.dev/"
ORIGIN = "https://kasaz1zou.github.io"
CACHE = ROOT / "results" / "gemini-proxy-cache.json"
WAIT = 6.5      # 問い合わせを送り始める間隔（Gemini 無料枠の「1分あたりの上限」を超えないように）


def refang(u):
    return u.replace("hxxp", "http").replace("[.]", ".")


def ask(url):
    req = urllib.request.Request(PROXY, data=json.dumps({"url": url}).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Origin": ORIGIN,
                                          "User-Agent": "phishing-guard-research/1.0"})
    t = time.perf_counter()
    with urllib.request.urlopen(req, timeout=60) as r:
        ai = json.loads(r.read())
    ai["seconds"] = round(time.perf_counter() - t, 2)
    return ai


def ask_retry(u):
    for attempt in range(8):
        try:
            return ask(refang(u))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "ignore")[:120]
            print(f"  HTTP {e.code} {body}", flush=True)
            if e.code == 400:
                return None
            if e.code == 429 and "1日" in body:
                raise SystemExit("Gemini の1日の無料枠を使い切りました。明日続きから実行してください。")
            if e.code == 429:  # 1分あたりの上限 → 1分待つ
                time.sleep(60)
                continue
            time.sleep(5 if "503" in body else 20)
        except Exception as e:
            print(f"  {type(e).__name__}: {e}", flush=True)
            time.sleep(10)
    return None


def main():
    rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    todo = [r["url"] for r in rows if r["url"] not in cache]
    print(f"{len(rows)} 件中 {len(todo)} 件を問い合わせます", flush=True)
    for i, u in enumerate(todo, 1):
        start = time.time()
        ai = ask_retry(u)
        if ai:
            cache[u] = ai
            CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")  # 1件ごとに保存
        if i % 10 == 0 or i == len(todo):
            print(f"{i}/{len(todo)}", flush=True)
        time.sleep(max(0, WAIT - (time.time() - start)))

if __name__ == "__main__":
    main()
