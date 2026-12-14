// 実験: 4つの判定方式の精度を比べる
//   1. 自作ルール（src/detector.js）
//   2. 公開機械学習モデル（pirocheto/phishing-url-detection、MITライセンス）
//   3. Gemini（URLだけを10件ずつまとめて送る。偽サイトのページは開かない）
//   4. 二段構え：公開モデルが「危険」としたURLだけ Gemini に確認させる
//
// 使い方:
//   npm run eval            … 世界のフィッシング（OpenPhish）
//   npm run eval:jp         … 日本向けフィッシング（JPCERT/CC）
//   GEMINI_API_KEY=xxxx を付けると Gemini も使う
//
// オプション（環境変数）:
//   GEMINI_MODEL  使うモデル（既定: gemini-3.5-flash-lite）
//   DELAY_MS      Gemini へのリクエスト間隔ミリ秒（既定: 4500）
//   DATASET       dataset（既定）または jp
//
// Gemini の結果は results/gemini-cache.json に保存し、同じURLは二度問い合わせない
// （無料枠は1モデルあたり1日の回数に上限がある）。
// data/*.csv の URL は誤クリック防止のため「無害化」(hxxp, [.]) してある。

import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { analyzeUrl } from "../src/detector.js";
import { askGeminiBatch, DEFAULT_MODEL } from "../src/gemini.js";
import { createMlScorer } from "./ml-node.mjs";

const refang = (u) => u.replace(/^hxxp/, "http").replaceAll("[.]", ".");
const defang = (u) => u.replace(/^http/, "hxxp").replaceAll(".", "[.]");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const file = (p) => new URL(`../${p}`, import.meta.url);

const apiKey = process.env.GEMINI_API_KEY;
const model = process.env.GEMINI_MODEL || DEFAULT_MODEL;
const delay = Number(process.env.DELAY_MS ?? 4500);
const BATCH = 10; // 1回のリクエストで判定させるURLの数
const datasetName = process.env.DATASET === "jp" ? "dataset-jp" : "dataset";
const ML_THRESHOLD = 0.5;

// 引用符つきCSVの1行を分割する
function parseCsvLine(line) {
  const out = []; let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
    else if (c === '"') q = true; else if (c === ",") { out.push(cur); cur = ""; } else cur += c;
  }
  out.push(cur);
  return out;
}
const rows = readFileSync(file(`data/${datasetName}.csv`), "utf8")
  .trim().split(/\r?\n/).slice(1).map((l) => {
    const [url, label, , brand = ""] = parseCsvLine(l);
    return { url: refang(url), label, brand };
  });

// フィッシングと正規を交互に並べる（途中で止まっても件数が偏らないように）
const ph = rows.filter((r) => r.label === "phishing");
const lg = rows.filter((r) => r.label === "legitimate");
const data = [];
for (let i = 0; i < Math.max(ph.length, lg.length); i++) {
  if (ph[i]) data.push(ph[i]);
  if (lg[i]) data.push(lg[i]);
}

// 1. ルール  2. 公開モデル
const ml = await createMlScorer();
const probs = await ml(data.map((r) => r.url));
const results = data.map((r, i) => {
  const rule = analyzeUrl(r.url);
  return { ...r, ruleScore: rule.score, ruleLevel: rule.level, mlProb: probs[i] };
});

// 3. Gemini（キャッシュつき）
mkdirSync(file("results/"), { recursive: true });
const cachePath = file("results/gemini-cache.json");
const cache = existsSync(cachePath) ? JSON.parse(readFileSync(cachePath, "utf8")) : {};
const key = (url) => `${model} batch${BATCH} ${defang(url)}`;
if (apiKey) {
  const todo = results.filter((r) => !cache[key(r.url)]);
  for (let i = 0; i < todo.length; i += BATCH) {
    const chunk = todo.slice(i, i + BATCH);
    try {
      const answers = await askGeminiBatch({ apiKey, model, urls: chunk.map((r) => r.url) });
      chunk.forEach((r, j) => {
        const ai = answers[j];
        if (ai) cache[key(r.url)] = { verdict: ai.verdict, confidence: ai.confidence,
          brand: ai.impersonated_brand || "", reason: (ai.reasons || [])[0] || "" };
      });
      writeFileSync(cachePath, JSON.stringify(cache, null, 1) + "\n");
    } catch (e) {
      if (/PerDay|per day/i.test(e.message)) {
        console.log("\n1日の無料枠に達したので止めます。明日もう一度実行すると続きから判定します。");
        break;
      }
      console.log(`\n${e.message.slice(0, 120)}`);
      if (/429|503/.test(e.message)) { await sleep(30000); i -= BATCH; continue; }
    }
    process.stdout.write(`\r${Math.min(i + BATCH, todo.length)}/${todo.length}`);
    await sleep(delay);
  }
  console.log();
}
for (const r of results) {
  const c = cache[key(r.url)];
  if (c) Object.assign(r, { ai: c.verdict, aiConf: c.confidence, aiBrand: c.brand, aiReason: c.reason });
}

// 評価指標
function metrics(name, predict) {
  let tp = 0, fp = 0, tn = 0, fn = 0, n = 0;
  for (const r of results) {
    const p = predict(r);
    if (p == null) continue;
    n++;
    const actual = r.label === "phishing";
    if (p && actual) tp++; else if (p && !actual) fp++; else if (!p && actual) fn++; else tn++;
  }
  const pct = (x) => (n ? Math.round(x * 1000) / 10 : null);
  const precision = tp / (tp + fp || 1), recall = tp / (tp + fn || 1);
  return { name, n, tp, fp, tn, fn, accuracy: pct((tp + tn) / n), precision: pct(precision),
    recall: pct(recall), f1: pct((2 * precision * recall) / (precision + recall || 1)) };
}

const mlFlag = (r) => r.mlProb >= ML_THRESHOLD;
const aiFlag = (r) => (r.ai ? r.ai !== "legitimate" : null);
const table = [
  metrics("自作ルール（注意以上）", (r) => r.ruleLevel !== "safe"),
  metrics("公開モデル", mlFlag),
];
if (results.some((r) => r.ai)) {
  table.push(
    metrics("Gemini（怪しい以上）", aiFlag),
    metrics("二段構え（公開モデル→Gemini）", (r) => (r.ai ? mlFlag(r) && aiFlag(r) : null)),
  );
}

console.table(table.map(({ name, n, accuracy, precision, recall, f1, fp, fn }) =>
  ({ 方式: name, 件数: n, 正解率: accuracy + "%", 適合率: precision + "%", 検出率: recall + "%", F1: f1 + "%", 誤検知: fp, 見逃し: fn })));
const geminiCalls = results.filter(mlFlag).length;
console.log(`二段構えで Gemini に問い合わせる件数: ${geminiCalls}/${results.length}`);

const stamp = datasetName === "dataset" ? "global" : "jp";
const csv = ["url,label,brand,ruleScore,ruleLevel,mlProb,ai,aiConf,aiBrand,aiReason",
  ...results.map((r) => [JSON.stringify(defang(r.url)), r.label, JSON.stringify(r.brand || ""), r.ruleScore, r.ruleLevel,
    r.mlProb.toFixed(4), r.ai ?? "", r.aiConf ?? "", JSON.stringify(r.aiBrand || ""), JSON.stringify(r.aiReason || "")].join(","))];
writeFileSync(file(`results/results-${stamp}.csv`), csv.join("\n") + "\n");
writeFileSync(file(`results/summary-${stamp}.json`), JSON.stringify({
  date: new Date().toISOString().slice(0, 10), dataset: datasetName, geminiModel: model,
  mlModel: "pirocheto/phishing-url-detection", mlThreshold: ML_THRESHOLD, geminiCallsTwoStage: geminiCalls, table,
}, null, 2) + "\n");
console.log(`results/results-${stamp}.csv と summary-${stamp}.json に保存しました`);
