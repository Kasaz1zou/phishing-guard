"""3方式の差を、同じURLどうしで比べる統計検定。

  入力: results/three-per-url.csv（eval_three.py が書く）
  出力: results/stats.json
  - McNemar 検定（正確二項）: 片方だけ正解したURLの数の偏りで、差があるかを見る
  - 正解率の差の95%信頼区間（同じURLを組で引くブートストラップ、1万回）
使い方: python ml/stats_tests.py [per-url.csv] [out.json]
"""
import csv, json, random, sys
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
src = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "three-per-url.csv"
out = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "results" / "stats.json"
rows = list(csv.DictReader(open(src, encoding="utf-8")))
y = [int(r["label"]) for r in rows]
pred = {m: [int(r[m + "_pred"]) for r in rows] for m in ("own", "gemini", "two_stage")}
ok = {m: [int(p == t) for p, t in zip(v, y)] for m, v in pred.items()}

def mcnemar(a, b):
    b01 = sum(1 for x, z in zip(a, b) if x and not z)  # a だけ正解
    b10 = sum(1 for x, z in zip(a, b) if z and not x)  # b だけ正解
    n, k = b01 + b10, min(b01, b10)
    p = min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0
    return b01, b10, p

def boot(a, b, reps=10000, seed=0):
    rnd, n = random.Random(seed), len(a)
    d = sorted(sum(a[i] - b[i] for i in (rnd.randrange(n) for _ in range(n))) / n * 100 for _ in range(reps))
    return round(d[int(0.025 * reps)], 2), round(d[int(0.975 * reps)], 2)

res = {"n": len(rows)}
for a, b in (("two_stage", "own"), ("two_stage", "gemini"), ("gemini", "own")):
    only_a, only_b, p = mcnemar(ok[a], ok[b])
    diff = round((sum(ok[a]) - sum(ok[b])) / len(rows) * 100, 2)
    res[f"{a}_vs_{b}"] = {"acc_diff_pt": diff, "ci95_pt": boot(ok[a], ok[b]),
                          f"only_{a}_correct": only_a, f"only_{b}_correct": only_b, "mcnemar_p": float(f"{p:.2g}")}
out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(res, ensure_ascii=False, indent=2))
