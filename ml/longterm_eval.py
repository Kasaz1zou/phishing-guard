"""長期的な性能評価: 「一度だけ学習したモデル」と「毎月学び直すモデル」を比べる

データ: JPCERT/CC が毎月公開する日本向けフィッシングURL（ml/collect_phishing.py で取得）
       正規サイトURL（ml/collect_legit.py で取得。サイト単位で学習用7割・評価用3割に分ける）

比べる方式（評価する月 m ごと）:
  A. 一度だけ学習 … START_TRAIN 年の1年分で1回だけ学習し、その後は更新しない
  B. 継続学習     … 月 m の直前12か月分で学び直す（m の月のデータは学習に使わない）
  P. 公開モデル   … pirocheto/phishing-url-detection（GitHub/Hugging Face、更新しない）

指標:
  検出率 … その月のフィッシングURL（最大 N_TEST 件）のうち、確率 0.5 以上と判定できた割合
  誤検知率 … 評価用の正規URLのうち、まちがって 0.5 以上と判定した割合

使い方: python ml/longterm_eval.py   → results/longterm.csv, results/longterm.json
"""
import csv, json, os, random, sys, time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import train, predict  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JP_DIR = ROOT / "data" / "phishing" / "jpcert"
LEGIT = ROOT / "data" / "legit" / "legit_urls.csv"
START_TRAIN = 2022          # A の学習に使う年
EVAL_FROM = (2023, 1)       # 評価を始める月
WINDOW = 12                 # B が学習に使う直近の月数
N_TEST = 500                # 各月の評価に使うフィッシングURLの数
STEP = 3                    # 何か月ごとに評価するか（3 = 四半期ごと。10分ほどで終わる）
THRESHOLD = 0.5


def months_between(a, b):
    y, m = a
    while (y, m) <= b:
        yield (y, m)
        m += 1
        if m == 13:
            y, m = y + 1, 1


def shift(ym, k):
    t = ym[0] * 12 + ym[1] - 1 + k
    return (t // 12, t % 12 + 1)


def load_jpcert():
    data = {}
    for f in sorted(JP_DIR.glob("*.csv")):
        ym = (int(f.stem[:4]), int(f.stem[4:]))
        rows = list(csv.reader(f.open(encoding="utf-8")))[1:]
        data[ym] = list(dict.fromkeys(r[1] for r in rows if len(r) > 1 and r[1].startswith("http")))
    return data


def load_legit(seed=0):
    rows = list(csv.DictReader(LEGIT.open(encoding="utf-8")))
    domains = sorted({r["domain"] for r in rows})
    random.Random(seed).shuffle(domains)
    test_domains = set(domains[: int(len(domains) * 0.3)])
    train_urls = [r["url"] for r in rows if r["domain"] not in test_domains]
    test_urls = [r["url"] for r in rows if r["domain"] in test_domains]
    return train_urls, test_urls


def public_model():
    """公開モデル（ONNX）。読み込めなければ None"""
    try:
        import onnxruntime as ort
        path = ROOT / "model" / "model.onnx"
        if not path.exists():
            return None
        sess = ort.InferenceSession(str(path))

        def run(urls):
            # 数千文字ある URL をそのまま渡すとメモリを使い切るので、先頭500文字にする
            urls = [u[:500] for u in urls]
            out = []
            for i in range(0, len(urls), 200):
                res = sess.run(None, {"inputs": np.array(urls[i:i + 200], dtype="str")})[1]
                out += [r[1] for r in res] if isinstance(res, list) else list(res[:, 1])
            return np.array(out)
        return run
    except Exception as e:  # ロケールなどの環境の問題
        print("公開モデルを読み込めませんでした:", str(e)[:120])
        return None


def main():
    t0 = time.time()
    jp = load_jpcert()
    legit_train, legit_test = load_legit()
    print(f"正規URL: 学習用 {len(legit_train):,} / 評価用 {len(legit_test):,}")
    last = max(jp)
    eval_months = [m for m in months_between(EVAL_FROM, last) if len(jp.get(m, [])) >= 50][::STEP]
    rng = random.Random(42)
    tests = {m: rng.sample(jp[m], min(N_TEST, len(jp[m]))) for m in eval_months}

    # A: 一度だけ学習
    a_train = [u for m in months_between((START_TRAIN, 1), (START_TRAIN, 12)) for u in jp.get(m, [])]
    model_a = train(a_train, legit_train, max_per_class=20000)
    fp_a = float(np.mean(predict(model_a, legit_test) >= THRESHOLD))
    pub = public_model()
    fp_p = float(np.mean(pub(legit_test) >= THRESHOLD)) if pub else None

    rows = []
    for m in eval_months:
        window = [u for k in range(WINDOW, 0, -1) for u in jp.get(shift(m, -k), [])]
        test_set = set(tests[m])
        window = [u for u in window if u not in test_set]  # 念のため評価データと重ならないように
        model_b = train(window, legit_train, seed=m[0] * 100 + m[1], max_per_class=20000)
        row = {
            "month": f"{m[0]}-{m[1]:02d}", "n_test": len(tests[m]),
            "recall_A": float(np.mean(predict(model_a, tests[m]) >= THRESHOLD)),
            "recall_B": float(np.mean(predict(model_b, tests[m]) >= THRESHOLD)),
            "recall_P": float(np.mean(pub(tests[m]) >= THRESHOLD)) if pub else None,
            "fp_A": fp_a,
            "fp_B": float(np.mean(predict(model_b, legit_test) >= THRESHOLD)),
            "fp_P": fp_p,
        }
        rows.append(row)
        print(f"{row['month']}  A {row['recall_A']:.1%}  B {row['recall_B']:.1%}"
              + (f"  P {row['recall_P']:.1%}" if pub else "") + f"   誤検知 A {fp_a:.1%} B {row['fp_B']:.1%}"
              + f"   ({time.time() - t0:.0f}s)", flush=True)

    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    with open(out / "longterm.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    summary = {
        "data": "JPCERT/CC phishurl-list", "start_train_A": START_TRAIN, "window_B_months": WINDOW,
        "legit_train": len(legit_train), "legit_test": len(legit_test), "threshold": THRESHOLD,
        "mean_recall_A": float(np.mean([r["recall_A"] for r in rows])),
        "mean_recall_B": float(np.mean([r["recall_B"] for r in rows])),
        "mean_recall_P": float(np.mean([r["recall_P"] for r in rows])) if pub else None,
        "fp_A": fp_a, "mean_fp_B": float(np.mean([r["fp_B"] for r in rows])), "fp_P": fp_p,
    }
    (out / "longterm.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
