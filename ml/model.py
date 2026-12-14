"""自作のフィッシングURL判定モデル

仕組み（公開モデル pirocheto/phishing-url-detection と同じ系統の手法）:
  1. URL を小文字にして、3〜5文字の並び（文字 n-gram）に分ける
     例: "login" → "log", "ogi", "gin", "logi", "ogin", "login"
  2. TF-IDF で各 n-gram に重みを付ける（どの URL にも出る並びは軽く、珍しい並びは重く）
  3. ロジスティック回帰で「フィッシングらしさ」の確率を出す

学習したモデルは JSON に書き出し、ブラウザ拡張機能（src/ml-model.js）でそのまま使う。
"""
import json, math, random
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

MAX_URL_LEN = 200       # 長いURLの後半はランダムな文字列が多いので切る（JS側も同じ処理）
NGRAM = (3, 5)
MAX_FEATURES = 100_000  # 拡張機能に入れるので語彙数を制限する


def normalize(url: str) -> str:
    """JS 側 normalize() と完全に同じ処理にすること"""
    return url.strip().lower()[:MAX_URL_LEN]


def train(phish_urls, legit_urls, seed=0, max_per_class=40_000):
    rng = random.Random(seed)
    phish = list(phish_urls)
    legit = list(legit_urls)
    if len(phish) > max_per_class:
        phish = rng.sample(phish, max_per_class)
    if len(legit) > max_per_class:
        legit = rng.sample(legit, max_per_class)
    X = [normalize(u) for u in phish + legit]
    y = np.array([1] * len(phish) + [0] * len(legit))
    vec = TfidfVectorizer(analyzer="char", ngram_range=NGRAM, lowercase=False, sublinear_tf=True,
                          min_df=2, max_features=MAX_FEATURES, dtype=np.float32)
    Xv = vec.fit_transform(X)
    clf = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced")
    clf.fit(Xv, y)
    return {"vec": vec, "clf": clf}


def predict(model, urls):
    Xv = model["vec"].transform([normalize(u) for u in urls])
    return model["clf"].predict_proba(Xv)[:, 1]


def export_json(model, path, meta=None):
    """拡張機能用に書き出す: n-gram ごとに [idf, 係数]。係数が小さい特徴は省いて軽くする"""
    vec, clf = model["vec"], model["clf"]
    coef = clf.coef_[0]
    idf = vec.idf_
    feats = {}
    for gram, i in vec.vocabulary_.items():
        # 正規化（ベクトルの長さ）には全特徴の idf が必要なので、係数が0に近くても idf は残す
        feats[gram] = [round(float(idf[i]), 4), round(float(coef[i]), 4)]
    out = {
        "format": "tfidf-char-logreg-v1",
        "ngram": list(NGRAM), "maxUrlLen": MAX_URL_LEN, "sublinearTf": True,
        "intercept": float(clf.intercept_[0]), "features": feats, "meta": meta or {},
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def predict_json(model_json, url):
    """export_json の結果だけで確率を計算する（JS 実装の答え合わせ用）"""
    s = normalize(url)
    counts = {}
    for n in range(model_json["ngram"][0], model_json["ngram"][1] + 1):
        for i in range(len(s) - n + 1):
            g = s[i:i + n]
            if g in model_json["features"]:
                counts[g] = counts.get(g, 0) + 1
    w = {g: (1 + math.log(c)) * model_json["features"][g][0] for g, c in counts.items()}
    norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
    z = model_json["intercept"] + sum(v / norm * model_json["features"][g][1] for g, v in w.items())
    return 1 / (1 + math.exp(-z))
