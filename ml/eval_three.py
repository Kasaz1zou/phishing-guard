"""3つの検知方法の比較（ポスター用）: 自作AIだけ / Geminiだけ / 二段構え

評価データ: data/dataset-2026-12-16.csv（400件）
  フィッシング … 海外100（PhishTank に 2026-12-15〜16 に報告された新しいもの）・日本100（JPCERT/CC 2026年9月）
  正規サイト   … 日本100（.jp）・海外100
  ※ 以前の評価データ（dataset.csv / dataset-jp.csv）と同じドメインは使っていない。1ドメイン1件。
Gemini の答え: results/gemini-proxy-cache.json（ml/ask_gemini.py で、本番と同じ中継サーバー経由で取得）

自作AIは、評価データと同じホスト・ドメインのURLを除いて学習し直したもの（ml/cascade_eval.py の train_fair）。
二段構えは、スマホ用ページと同じ「自作AIの危険度が 10〜89% のときだけ Gemini に聞く」。

使い方: python ml/eval_three.py → results/three.json, results/three.csv
"""
import csv, json, sys, time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cascade_eval as ce  # noqa: E402
from model import predict  # noqa: E402

ROOT = ce.ROOT
DATA = ROOT / "data" / "dataset-2026-12-16.csv"
CACHE = ROOT / "results" / "gemini-proxy-cache.json"
LO, HI = 0.10, 0.90
SWEEP = [(0.4, 0.6), (0.3, 0.7), (0.2, 0.8), (0.1, 0.9), (0.05, 0.95), (0.02, 0.98)]
ce.TEST_DAY = "2026-12-15T04"  # これより前に報告された PhishTank のURLだけを学習に使う


def rates(y, pred, region, regions):
    out = {}
    for name, sel in [("全体", None)] + [(r, r) for r in regions]:
        idx = [i for i in range(len(y)) if sel is None or region[i] == sel]
        ph = [i for i in idx if y[i] == 1]
        lg = [i for i in idx if y[i] == 0]
        out[name] = {
            "accuracy": round(100 * np.mean([pred[i] == y[i] for i in idx]), 1),
            "phish_detected": round(100 * np.mean([pred[i] == 1 for i in ph]), 1),   # フィッシングを見抜けた割合
            "legit_correct": round(100 * np.mean([pred[i] == 0 for i in lg]), 1),    # 正規サイトを正規と判定できた割合
            "n_phish": len(ph), "n_legit": len(lg),
        }
    return out


def main():
    t0 = time.time()
    cache = json.loads(CACHE.read_text(encoding="utf-8"))
    rows = []
    for r in csv.DictReader(DATA.open(encoding="utf-8")):
        g = cache.get(r["url"])
        if g is None or "verdict" not in g:
            continue
        rows.append({"url": ce.refang(r["url"]), "y": int(r["label"] == "phishing"), "region": r["region"],
                     "gemini": int(g["verdict"] in ("phishing", "suspicious")), "sec": g.get("seconds")})
    print(f"評価データ: {len(rows)} 件（Gemini の答えがあるもの）")
    model = ce.train_fair(rows)
    urls = [r["url"] for r in rows]
    t = time.perf_counter()
    p = predict(model, urls)
    own_ms = (time.perf_counter() - t) * 1000 / len(rows)
    y = [r["y"] for r in rows]
    region = [r["region"] for r in rows]
    gem = np.array([r["gemini"] for r in rows])
    secs = [r["sec"] for r in rows if r["sec"]]
    gem_sec = float(np.mean(secs))
    regions = ["日本", "海外"]

    own = (p >= 0.5).astype(int)
    ask = (p >= LO) & (p < HI)
    cas = np.where(ask, gem, (p >= HI).astype(int))
    methods = {
        "自作AIだけ": {"pred": own, "share": 0.0},
        "Geminiだけ": {"pred": gem, "share": 100.0},
        "二段構え": {"pred": cas, "share": round(100 * ask.mean(), 1)},
    }
    result = {"date": time.strftime("%Y-%m-%d"), "n": len(rows), "band": [LO, HI],
              "own_ms_per_url": round(own_ms, 3), "gemini_sec_per_url": round(gem_sec, 2),
              "gemini_sec_median": round(float(np.median(secs)), 2), "methods": {}, "sweep": []}
    for name, m in methods.items():
        avg_sec = own_ms / 1000 + m["share"] / 100 * gem_sec if name != "Geminiだけ" else gem_sec
        result["methods"][name] = {"gemini_share": m["share"], "avg_sec_per_url": round(avg_sec, 3),
                                   **rates(y, list(m["pred"]), region, regions)}
    for lo, hi in SWEEP:
        a = (p >= lo) & (p < hi)
        pr = np.where(a, gem, (p >= hi).astype(int))
        r = rates(y, list(pr), region, regions)["全体"]
        result["sweep"].append({"lo": lo, "hi": hi, "gemini_share": round(100 * a.mean(), 1), **r})

    out = ROOT / "results"
    (out / "three.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    with (out / "three.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["方法", "対象", "正解率", "フィッシング検出率", "正規を正しく判定", "Gemini利用率", "1件あたり秒"])
        for name, m in result["methods"].items():
            for k in ["全体"] + regions:
                s = m[k]
                w.writerow([name, k, s["accuracy"], s["phish_detected"], s["legit_correct"], m["gemini_share"], m["avg_sec_per_url"]])

    print(f"自作AI 1件 {own_ms:.3f} ms / Gemini 1件 平均 {gem_sec:.2f} 秒")
    print(f"{'方法':<10}{'対象':<4}{'正解率':>8}{'検出率':>8}{'正規OK':>8}{'Gemini':>8}{'秒/件':>8}")
    for name, m in result["methods"].items():
        for k in ["全体"] + regions:
            s = m[k]
            print(f"{name:<10}{k:<4}{s['accuracy']:>8}{s['phish_detected']:>8}{s['legit_correct']:>8}{m['gemini_share']:>8}{m['avg_sec_per_url']:>8}")
    print("しきい値を変えた二段構え:")
    for s in result["sweep"]:
        print(f"  {s['lo']}〜{s['hi']}: Gemini {s['gemini_share']}%  正解率 {s['accuracy']}  検出 {s['phish_detected']}  正規OK {s['legit_correct']}")
    print(f"({time.time() - t0:.0f} 秒)")


if __name__ == "__main__":
    main()
