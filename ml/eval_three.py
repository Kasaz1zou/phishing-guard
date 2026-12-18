"""3つの検知方法の比較（ポスター用）: 自作AIだけ / Geminiだけ / 二段構え

評価データ: data/dataset-2026-12-16.csv（400件）
  フィッシング … 海外100（PhishTank に 2026-12-15〜16 に報告された新しいもの）・日本100（JPCERT/CC 2026年9月）
  正規サイト   … 日本100（.jp）・海外100
  ※ 以前の評価データ（dataset.csv / dataset-jp.csv）と同じドメインは使っていない。1ドメイン1件。
Gemini の答え: results/gemini-batch-cache.json（ml/ask_gemini_batch.py で10件ずつまとめて取得）
  1件ずつ聞いた結果（results/gemini-proxy-cache.json）と重なるURLで、判定の一致率も出す。

自作AIは、評価データと同じホスト・ドメインのURLを除いて学習し直したもの（ml/cascade_eval.py の train_fair）。
二段構えは、スマホ用ページと同じ「自作AIの危険度が 10〜89% のときだけ Gemini に聞く」。

使い方: python ml/eval_three.py → results/three.json, results/three.csv, results/three-per-url.csv
       python ml/eval_three.py dataset-testB.csv -testB → results/three-testB.json など（再現性の確認用）
"""
import csv, json, sys, time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cascade_eval as ce  # noqa: E402
from model import predict  # noqa: E402

ROOT = ce.ROOT
DATA = ROOT / "data" / (sys.argv[1] if len(sys.argv) > 1 else "dataset-1000.csv")
SUF = sys.argv[2] if len(sys.argv) > 2 else ""  # 出力ファイル名の後ろに付ける（例: -testB）
CACHE = ROOT / "results" / "gemini-batch-cache.json"        # 10件ずつまとめて聞いた結果（全400件）
SINGLE = ROOT / "results" / "gemini-proxy-cache.json"       # 1件ずつ聞いた結果（一部）。一致率の確認に使う
LO, HI = 0.10, 0.90
SWEEP = [(0.4, 0.6), (0.3, 0.7), (0.2, 0.8), (0.1, 0.9), (0.05, 0.95), (0.02, 0.98)]
ce.TEST_DAY = "2026-12-10"  # これより前に報告された PhishTank のURLだけを学習に使う


def wilson(pct, n, z=1.96):
    """割合（%）の95%信頼区間（Wilson法）"""
    q = pct / 100
    c = (q + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(q * (1 - q) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]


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
        o = out[name]
        o["ci95"] = {"accuracy": wilson(o["accuracy"], len(idx)),
                     "phish_detected": wilson(o["phish_detected"], len(ph)),
                     "legit_correct": wilson(o["legit_correct"], len(lg))}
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
                     "gemini": int(g["verdict"] in ("phishing", "suspicious")), "sec": None, "raw": r["url"],
                     "source": r["source"], "verdict": g["verdict"]})
    print(f"評価データ: {len(rows)} 件（Gemini の答えがあるもの）")
    model = ce.train_fair(rows)
    urls = [r["url"] for r in rows]
    t = time.perf_counter()
    p = predict(model, urls)
    own_ms = (time.perf_counter() - t) * 1000 / len(rows)
    y = [r["y"] for r in rows]
    region = [r["region"] for r in rows]
    gem = np.array([r["gemini"] for r in rows])
    single = json.loads(SINGLE.read_text(encoding="utf-8")) if SINGLE.exists() else {}
    both = [(r["gemini"], int(single[r["raw"]]["verdict"] in ("phishing", "suspicious"))) for r in rows if r["raw"] in single]
    agree = round(100 * np.mean([a == b for a, b in both]), 1) if both else None
    print(f"1件ずつ聞いた結果との一致率: {agree}%（{len(both)} 件）")
    secs = [v["seconds"] for v in single.values() if "seconds" in v]  # 1件あたりの時間は、1件ずつ聞いたときの実測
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
              "gemini_sec_median": round(float(np.median(secs)), 2), "agreement_single_vs_batch": agree,
              "n_agreement": len(both), "methods": {}, "sweep": []}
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
    (out / "three.json".replace("three", "three" + SUF)).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    with (out / "three.csv".replace("three", "three" + SUF)).open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["方法", "対象", "正解率", "フィッシング検出率", "正規を正しく判定", "Gemini利用率", "1件あたり秒"])
        for name, m in result["methods"].items():
            for k in ["全体"] + regions:
                s = m[k]
                w.writerow([name, k, s["accuracy"], s["phish_detected"], s["legit_correct"], m["gemini_share"], m["avg_sec_per_url"]])

    # URLごとの判定（見逃し・誤警告の内訳分析用。URLは無害化した形で保存）
    with (out / "three-per-url.csv".replace("three", "three" + SUF)).open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "label", "region", "source", "own_risk", "asked_gemini", "gemini_verdict",
                    "own_pred", "gemini_pred", "two_stage_pred"])
        for i, r in enumerate(rows):
            w.writerow([r["raw"], r["y"], r["region"], r["source"], round(float(p[i]), 4), int(ask[i]),
                        r["verdict"], int(own[i]), int(gem[i]), int(cas[i])])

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
