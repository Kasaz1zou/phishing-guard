// 実験: ルール判定と Gemini 判定の精度を比べる
//
// 使い方:
//   node scripts/evaluate.mjs                       … ルール判定だけ
//   GEMINI_API_KEY=xxxx node scripts/evaluate.mjs   … Gemini も使う（URLだけを送る。ページは開かない）
//
// オプション（環境変数）:
//   GEMINI_MODEL  使うモデル（既定: gemini-3.5-flash-lite）
//   DELAY_MS      リクエスト間隔ミリ秒（既定: 6500 = 無料枠の回数制限よけ）
//   LIMIT         各ラベルから使う件数（既定: 全件）
//
// data/dataset.csv の URL は誤クリック防止のため「無害化」(hxxp, [.]) してある。

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { analyzeUrl } from "../src/detector.js";
import { askGemini, combine, DEFAULT_MODEL } from "../src/gemini.js";

const refang = (u) => u.replace(/^hxxp/, "http").replaceAll("[.]", ".");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const apiKey = process.env.GEMINI_API_KEY;
const model = process.env.GEMINI_MODEL || DEFAULT_MODEL;
const delay = Number(process.env.DELAY_MS ?? 6500);
const limit = Number(process.env.LIMIT || Infinity);

const rows = readFileSync(new URL("../data/dataset.csv", import.meta.url), "utf8")
  .trim().split("\n").slice(1).map((l) => {
    const [url, label] = l.split(",");
    return { url: refang(url), label };
  });
// フィッシングと正規を交互に並べる（途中で止まっても件数が偏らないように）
const ph = rows.filter((r) => r.label === "phishing").slice(0, limit);
const lg = rows.filter((r) => r.label === "legitimate").slice(0, limit);
const data = [];
for (let i = 0; i < Math.max(ph.length, lg.length); i++) {
  if (ph[i]) data.push(ph[i]);
  if (lg[i]) data.push(lg[i]);
}
let quotaExhausted = false;

const results = [];
for (const [i, r] of data.entries()) {
  const rule = analyzeUrl(r.url);
  const row = { ...r, ruleScore: rule.score, ruleLevel: rule.level, ai: null, aiConf: null, final: rule.level };
  if (apiKey && !quotaExhausted) {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const ai = await askGemini({ apiKey, model, url: r.url });
        row.ai = ai.verdict; row.aiConf = ai.confidence; row.aiReason = (ai.reasons || [])[0] || "";
        row.final = combine(rule, ai);
        break;
      } catch (e) {
        row.aiError = e.message.slice(0, 120);
        if (/per day|PerDay/i.test(e.message)) {
          // 無料枠の1日の上限。ここで Gemini 判定を打ち切り、残りはルール判定だけ集計する
          console.log(`\n1日の無料枠に達したため、${i} 件目で Gemini 判定を止めました`);
          quotaExhausted = true;
          break;
        }
        if (/429/.test(e.message)) await sleep(30000); else break;
      }
    }
    if (!quotaExhausted) {
      process.stdout.write(`\r${i + 1}/${data.length}`);
      await sleep(delay);
    }
  }
  results.push(row);
}
if (apiKey) console.log();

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
  const pct = (x) => (n ? (x * 100).toFixed(1) + "%" : "-");
  const precision = tp / (tp + fp || 1), recall = tp / (tp + fn || 1);
  return {
    name, n, tp, fp, tn, fn,
    accuracy: pct((tp + tn) / n), precision: pct(precision), recall: pct(recall),
    f1: pct((2 * precision * recall) / (precision + recall || 1)),
  };
}

const table = [
  metrics("ルール（危険のみ）", (r) => r.ruleLevel === "danger"),
  metrics("ルール（注意以上）", (r) => r.ruleLevel !== "safe"),
];
if (apiKey) {
  table.push(
    metrics("Gemini（怪しい以上）", (r) => (r.ai ? r.ai !== "legitimate" : null)),
    metrics("Gemini（フィッシングのみ）", (r) => (r.ai ? r.ai === "phishing" : null)),
    metrics("組み合わせ（注意以上）", (r) => (r.ai ? r.final !== "safe" : null)),
  );
}

console.table(table.map(({ name, n, accuracy, precision, recall, f1, fp, fn }) =>
  ({ 方式: name, 件数: n, 正解率: accuracy, 適合率: precision, 検出率: recall, F1: f1, 誤検知: fp, 見逃し: fn })));

mkdirSync(new URL("../results/", import.meta.url), { recursive: true });
const stamp = new Date().toISOString().slice(0, 10);
const defang = (u) => u.replace(/^http/, "hxxp").replaceAll(".", "[.]");
const csv = ["url,label,ruleScore,ruleLevel,ai,aiConf,final,aiReason,aiError",
  ...results.map((r) => [defang(r.url), r.label, r.ruleScore, r.ruleLevel, r.ai ?? "", r.aiConf ?? "", r.final,
    JSON.stringify(r.aiReason || ""), JSON.stringify(r.aiError || "")].join(","))].join("\n");
writeFileSync(new URL(`../results/results-${stamp}.csv`, import.meta.url), csv + "\n");
writeFileSync(new URL(`../results/summary-${stamp}.json`, import.meta.url),
  JSON.stringify({ date: stamp, model: apiKey ? model : null, table }, null, 2) + "\n");
console.log(`results/results-${stamp}.csv と summary-${stamp}.json に保存しました`);
