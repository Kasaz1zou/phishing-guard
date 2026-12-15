"""二段構え（カスケード）の評価: 自作AIで先にふるい分け、迷ったURLだけ Gemini に聞く

比べる方式:
  自作AIだけ   … 自作モデルの確率が 0.5 以上なら「フィッシング」
  Geminiだけ   … 全URLを Gemini に聞く（「怪しい」以上を「フィッシング」とする）
  二段構え     … 自作モデルの確率 p が  p < LO なら正規、p >= HI ならフィッシングと即決し、
                  LO <= p < HI の「迷う」URLだけ Gemini に聞く。LO・HI を変えて何通りも試す

評価データ: data/dataset.csv（OpenPhish + 有名サイト）と data/dataset-jp.csv（JPCERT/CC + 日本の正規サイト）
            計400件（フィッシング200 / 正規200）
Gemini の答え: results/gemini-cache.json（以前の実験で gemini-3.5-flash-lite に聞いた結果。APIは呼ばない）

公平にするため、自作モデルは評価データと同じホスト・同じドメインのURLを抜いて学習し直す。
（本番用モデルは評価データのURLを学習に使ってしまっているため、そのままでは成績が良く出すぎる）

使い方: python ml/cascade_eval.py   → results/cascade.csv, results/cascade.json
"""
import csv, json, sys, time
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import train, predict  # noqa: E402
from longterm_eval import load_jpcert, load_legit, shift, WINDOW  # noqa: E402
from build_top_domains import registered_domain  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GEMINI_MODEL = "gemini-3.5-flash-lite"
DATASETS = ["dataset.csv", "dataset-jp.csv"]
TEST_DAY = "2026-12-14"   # 評価用の海外フィッシングURLを集めた日
BANDS = [(0.5, 0.5), (0.4, 0.6), (0.3, 0.7), (0.2, 0.8), (0.1, 0.9), (0.05, 0.95), (0.02, 0.98), (0.0, 1.01)]


def refang(u):
    return u.replace("hxxp", "http").replace("[.]", ".")


def host(u):
    return (urlsplit(u).hostname or "").lower()


def load_test():
    raw = json.loads((ROOT / "results" / "gemini-cache.json").read_text(encoding="utf-8"))
    # キーは「モデル名 URL」か「モデル名 batchN URL」（まとめて聞いたとき）
    cache = {k.split(" ")[-1]: v for k, v in raw.items() if k.startswith(GEMINI_MODEL + " ")}
    rows = []
    for name in DATASETS:
        for r in csv.DictReader((ROOT / "data" / name).open(encoding="utf-8")):
            g = cache.get(r["url"])
            rows.append({
                "set": name, "url": refang(r["url"]), "y": int(r["label"] == "phishing"),
                "gemini": None if g is None else int(g["verdict"] in ("phishing", "suspicious")),
            })
    return rows


def load_phishtank(before="9999"):
    """PhishTank の確認済みフィッシングURL（海外が中心）。before より前に報告されたものだけ"""
    out = []
    for f in sorted((ROOT / "data" / "phishing" / "phishtank").glob("*.csv")):
        out += [refang(r["url"]) for r in csv.DictReader(f.open(encoding="utf-8")) if r["submitted_at"] < before]
    return list(dict.fromkeys(out))


def train_fair(test_rows, use_phishtank=True):
    """評価データと同じホスト・登録ドメインのURLを除いて、本番と同じ作り方で学習する"""
    bad_hosts = {host(r["url"]) for r in test_rows}
    bad_domains = {registered_domain(h) for h in bad_hosts}
    keep = lambda u: host(u) not in bad_hosts and registered_domain(host(u)) not in bad_domains

    jp = load_jpcert()
    last = max(jp)
    phish = [u for k in range(WINDOW - 1, -1, -1) for u in jp.get(shift(last, -k), [])]
    for f in sorted((ROOT / "data" / "phishing" / "openphish").glob("*.csv")):
        phish += [refang(r["url"]) for r in csv.DictReader(f.open(encoding="utf-8"))]
    if use_phishtank:
        phish += load_phishtank(before=TEST_DAY)  # 評価データ（2026-12-14 収集）より前のものだけ
    legit_train, legit_test = load_legit()
    top = json.loads((ROOT / "model" / "top-domains.json").read_text(encoding="utf-8"))["domains"]
    extra = [f"https://{d}/" for d in top] + [f"https://www.{d}/" for d in top[::2]]
    phish = [u for u in phish if keep(u)]
    legit = [u for u in legit_train + legit_test + extra if keep(u)]
    print(f"学習データ（評価データと重なるドメインを除外）: フィッシング {len(phish):,} / 正規 {len(legit):,}")
    return train(phish, legit, max_per_class=80_000)


def score(y, pred):
    y, pred = np.array(y), np.array(pred)
    tp = int(((pred == 1) & (y == 1)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    return {"accuracy": round(100 * (tp + tn) / len(y), 1), "recall": round(100 * tp / max(1, tp + fn), 1),
            "fp_rate": round(100 * fp / max(1, fp + tn), 1), "tp": tp, "fn": fn, "fp": fp, "tn": tn}


def main():
    t0 = time.time()
    rows = [r for r in load_test() if r["gemini"] is not None]
    print(f"評価データ: {len(rows)} 件（Geminiの答えがあるもの）")
    print("改良前（海外データ少なめ）:", end=" ")
    p_old = predict(train_fair(rows, use_phishtank=False), [r["url"] for r in rows])
    print("改良後（PhishTank 追加）:", end=" ")
    model = train_fair(rows)

    t1 = time.perf_counter()
    p = predict(model, [r["url"] for r in rows])
    ms_per_url = (time.perf_counter() - t1) * 1000 / len(rows)
    y = [r["y"] for r in rows]
    gem = [r["gemini"] for r in rows]

    results = [{"method": "自作AIだけ（改良前）", "lo": None, "hi": None, "gemini_calls": 0,
                **score(y, (p_old >= 0.5).astype(int))},
               {"method": "自作AIだけ", "lo": None, "hi": None, "gemini_calls": 0, **score(y, (p >= 0.5).astype(int))},
               {"method": "Geminiだけ", "lo": None, "hi": None, "gemini_calls": len(rows), **score(y, gem)}]
    for lo, hi in BANDS[1:-1]:
        ask = (p >= lo) & (p < hi)
        pred = np.where(ask, gem, (p >= hi).astype(int))
        results.append({"method": f"二段構え {lo}〜{hi}", "lo": lo, "hi": hi,
                        "gemini_calls": int(ask.sum()), **score(y, pred)})
    for r in results:
        r["gemini_share"] = round(100 * r["gemini_calls"] / len(rows), 1)

    # データセット別（日本向け / 海外）の内訳
    by_set = {}
    for name in DATASETS:
        idx = [i for i, r in enumerate(rows) if r["set"] == name]
        by_set[name] = {"自作AIだけ（改良前）": score([y[i] for i in idx], [int(p_old[i] >= 0.5) for i in idx]),
                        "自作AIだけ": score([y[i] for i in idx], [int(p[i] >= 0.5) for i in idx]),
                        "Geminiだけ": score([y[i] for i in idx], [gem[i] for i in idx])}

    out_dir = ROOT / "results"
    with (out_dir / "cascade.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0]))
        w.writeheader(); w.writerows(results)
    (out_dir / "cascade.json").write_text(json.dumps({
        "date": time.strftime("%Y-%m-%d"), "n": len(rows), "geminiModel": GEMINI_MODEL,
        "ownModelMsPerUrl": round(ms_per_url, 3), "results": results, "bySet": by_set,
        "probs": [round(float(x), 4) for x in p], "labels": y, "gemini": gem,
    }, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"\n自作AIの判定時間: 1件あたり {ms_per_url:.3f} ms")
    print(f"{'方式':<22}{'Gemini利用':>10}{'正解率':>8}{'検出率':>8}{'誤検知':>8}")
    for r in results:
        print(f"{r['method']:<22}{r['gemini_share']:>9}%{r['accuracy']:>7}%{r['recall']:>7}%{r['fp_rate']:>7}%")
    print(f"\n({time.time() - t0:.0f} 秒)")


if __name__ == "__main__":
    main()
