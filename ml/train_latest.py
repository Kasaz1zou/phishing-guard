"""最新のデータで学び直し、拡張機能に入れるモデルを書き出す（継続学習。GitHub Actions から毎月実行）

  直近 WINDOW か月の JPCERT/CC フィッシングURL ＋ 集めた OpenPhish の URL ＋ 正規URL で学習
  → model/phish-model.json（拡張機能が読み込む）
  → 学習に使っていない最新月のデータがあれば、その成績も meta に記録する

使い方: python ml/build_top_domains.py && python ml/train_latest.py
"""
import csv, datetime as dt, json, sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import train, predict, export_json, predict_json  # noqa: E402
from longterm_eval import load_jpcert, load_legit, shift, WINDOW  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "model" / "phish-model.json"


def refang(u):
    return u.replace("hxxp", "http", 1).replace("[.]", ".")


def main():
    jp = load_jpcert()
    last = max(jp)
    months = [shift(last, -k) for k in range(WINDOW - 1, -1, -1)]
    phish = [u for m in months for u in jp.get(m, [])]
    op_dir = ROOT / "data" / "phishing" / "openphish"
    for f in sorted(op_dir.glob("*.csv")):
        phish += [refang(r["url"]) for r in csv.DictReader(f.open(encoding="utf-8"))]
    # 海外のフィッシング（JPCERT/CC は日本向けばかりなので、海外のものに弱くなるのを防ぐ）
    for f in sorted((ROOT / "data" / "phishing" / "phishtank").glob("*.csv")):
        phish += [refang(r["url"]) for r in csv.DictReader(f.open(encoding="utf-8"))]
    phish = list(dict.fromkeys(phish))
    legit_train, legit_test = load_legit()
    # 有名サイトのトップページも正規として学ばせる（.com などの見た目だけで危険と判定しないように）
    top = json.loads((ROOT / "model" / "top-domains.json").read_text(encoding="utf-8"))["domains"]
    extra = [f"https://{d}/" for d in top] + [f"https://www.{d}/" for d in top[::2]]
    model = train(phish, legit_train + legit_test + extra, max_per_class=80_000)  # 本番用は正規URLを全部使う
    fp = float(np.mean(predict(model, legit_test) >= 0.5))
    meta = {
        "trainedAt": dt.date.today().isoformat(),
        "phishingMonths": f"{months[0][0]}-{months[0][1]:02d}〜{last[0]}-{last[1]:02d}",
        "nPhishing": len(phish), "nLegit": len(legit_train) + len(legit_test) + len(extra),
        "source": "JPCERT/CC phishurl-list, OpenPhish, PhishTank, Tranco",
    }
    export_json(model, OUT, meta)
    m = json.loads(OUT.read_text(encoding="utf-8"))
    # 書き出した JSON での計算が sklearn と一致するか確認する
    sample = phish[:50] + legit_test[:50]
    diff = max(abs(predict_json(m, u) - p) for u, p in zip(sample, predict(model, sample)))
    assert diff < 1e-3, f"JSON と sklearn の結果がずれています: {diff}"
    print(f"学習データ: フィッシング {len(phish):,} 件 / 正規 {meta['nLegit']:,} 件")
    print(f"→ {OUT.relative_to(ROOT)}（{OUT.stat().st_size / 1e6:.1f} MB）、正規URLの誤検知（学習に使ったURLなので参考値） {fp:.1%}")


if __name__ == "__main__":
    main()
