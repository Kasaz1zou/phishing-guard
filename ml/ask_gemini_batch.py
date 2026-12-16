"""評価データの全URLを、10件ずつまとめて Gemini に聞く（中継サーバー経由）

1件ずつ聞くと Gemini 無料枠の回数制限と混雑で時間がかかりすぎるため、10件を1回で聞く。
使い方: python ml/ask_gemini_batch.py data/dataset-2026-12-16.csv
  → results/gemini-batch-cache.json に { URL: {verdict, confidence, ...} } を保存
1件ずつ聞いた結果（results/gemini-proxy-cache.json）と重なるURLで、判定の一致率を確かめる（ml/eval_three.py）。
"""
import csv, json, sys, time, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = "https://phishing-guard-gemini.kasaz1zou.workers.dev/"
ORIGIN = "https://kasaz1zou.github.io"
CACHE = ROOT / "results" / "gemini-batch-cache.json"
SIZE = 10
WAIT = 8.0


def refang(u):
    return u.replace("hxxp", "http").replace("[.]", ".")


def ask(urls):
    req = urllib.request.Request(PROXY, data=json.dumps({"urls": [refang(u) for u in urls]}).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Origin": ORIGIN,
                                          "User-Agent": "phishing-guard-research/1.0"})
    t = time.perf_counter()
    with urllib.request.urlopen(req, timeout=120) as r:
        res = json.loads(r.read())["results"]
    sec = round(time.perf_counter() - t, 2)
    out = {}
    for item in res:
        i = int(item.get("index", 0)) - 1
        if 0 <= i < len(urls):
            item["batch_seconds"] = sec
            out[urls[i]] = item
    return out


def main():
    rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    todo = [r["url"] for r in rows if r["url"] not in cache]
    groups = [todo[i:i + SIZE] for i in range(0, len(todo), SIZE)]
    print(f"{len(todo)} 件を {len(groups)} 回に分けて問い合わせます", flush=True)
    for n, g in enumerate(groups, 1):
        start = time.time()
        for attempt in range(10):
            try:
                cache.update(ask(g))
                break
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "ignore")[:120]
                print(f"  HTTP {e.code} {body}", flush=True)
                if "1日" in body:
                    CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")
                    raise SystemExit("1日の上限に達しました")
                time.sleep(60 if e.code == 429 else 5)
            except Exception as e:
                print(f"  {type(e).__name__}: {e}", flush=True)
                time.sleep(10)
        CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{n}/{len(groups)}（{len(cache)} 件）", flush=True)
        time.sleep(max(0, WAIT - (time.time() - start)))


if __name__ == "__main__":
    main()
