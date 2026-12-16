"""評価データの全URLを Gemini に聞いて保存する（本番と同じ中継サーバー経由）

使い方: python ml/ask_gemini.py data/dataset-2026-12-16.csv
  → results/gemini-proxy-cache.json に { URL: {verdict, confidence, ..., seconds} } を追記保存
  2秒ごとに1件ずつ送り、最大4件を並行して待つ（400件で約15分）
  Gemini が混んでいる（503）ときは5秒待って聞き直す
"""
import csv, json, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = "https://phishing-guard-gemini.kasaz1zou.workers.dev/"
ORIGIN = "https://kasaz1zou.github.io"
CACHE = ROOT / "results" / "gemini-proxy-cache.json"
WAIT = 2.0      # 問い合わせを送り始める間隔（1分に30件ほど）
WORKERS = 4     # 同時に待てる問い合わせの数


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
            if e.code == 429 and "無料枠" in body:
                raise SystemExit("Gemini の1日の無料枠を使い切りました。明日続きから実行してください。")
            time.sleep(5 if "503" in body else 20)
        except Exception as e:
            print(f"  {type(e).__name__}: {e}", flush=True)
            time.sleep(10)
    return None


def main():
    rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    todo = [r["url"] for r in rows if r["url"] not in cache]
    print(f"{len(rows)} 件中 {len(todo)} 件を問い合わせます（{WORKERS} 件ずつ並行）", flush=True)
    done = 0
    with ThreadPoolExecutor(WORKERS) as ex:
        futs = {}
        for u in todo:
            futs[ex.submit(ask_retry, u)] = u
            time.sleep(WAIT)  # 送り始める間隔をあける（中継サーバーの1分あたりの上限を超えないように）
        for f in as_completed(futs):
            ai = f.result()
            if ai:
                cache[futs[f]] = ai
            done += 1
            if ai or done == len(todo):  # 1件ごとに保存（途中で止まっても失わない）
                CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")
                print(f"{done}/{len(todo)}", flush=True)


if __name__ == "__main__":
    main()
