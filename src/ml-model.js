// 自作AIモデル（ml/model.py で学習し、model/phish-model.json に書き出したもの）をブラウザで動かす
// 計算は ml/model.py の predict_json() と同じ:
//   URL → 小文字・先頭200文字 → 3〜5文字の並び（n-gram）を数える
//   → (1 + log(回数)) × idf で重み付け → 長さ1に正規化 → 係数との内積 + 切片 → シグモイド

export function normalize(url, maxLen = 200) {
  return url.trim().toLowerCase().slice(0, maxLen);
}

/**
 * @param {object} model  phish-model.json の中身
 * @param {string} url
 * @returns {{prob:number, top:{gram:string, contrib:number}[]}}  prob はフィッシングである確率（0〜1）
 */
export function scoreUrl(model, url) {
  const s = normalize(url, model.maxUrlLen);
  const feats = model.features;
  const counts = new Map();
  for (let n = model.ngram[0]; n <= model.ngram[1]; n++) {
    for (let i = 0; i + n <= s.length; i++) {
      const g = s.slice(i, i + n);
      if (Object.prototype.hasOwnProperty.call(feats, g)) counts.set(g, (counts.get(g) || 0) + 1);
    }
  }
  let sq = 0;
  const w = [];
  for (const [g, c] of counts) {
    const v = (1 + Math.log(c)) * feats[g][0];
    w.push([g, v]);
    sq += v * v;
  }
  const norm = Math.sqrt(sq) || 1;
  let z = model.intercept;
  const contribs = w.map(([g, v]) => {
    const contrib = (v / norm) * feats[g][1];
    z += contrib;
    return { gram: g, contrib };
  });
  contribs.sort((a, b) => b.contrib - a.contrib);
  return { prob: 1 / (1 + Math.exp(-z)), top: contribs.slice(0, 5) };
}

let cached = null;
/** 拡張機能に同梱したモデルを読み込む（1回だけ） */
export async function loadModel() {
  if (!cached) {
    const res = await fetch(chrome.runtime.getURL("model/phish-model.json"));
    cached = await res.json();
  }
  return cached;
}

let trustedCache = null;

/** 信頼済みドメイン（ml/build_top_domains.py で作る、アクセス上位の有名サイト）の Set */
export async function loadTrusted() {
  if (!trustedCache) {
    try {
      const res = await fetch(chrome.runtime.getURL("model/top-domains.json"));
      trustedCache = new Set((await res.json()).domains);
    } catch {
      trustedCache = new Set();
    }
  }
  return trustedCache;
}
