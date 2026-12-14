import { test } from "node:test";
import assert from "node:assert/strict";
import { askGemini, combine } from "../src/gemini.js";

const fakeFetch = (payload, status = 200) => async (url, opts) => {
  fakeFetch.last = { url, body: JSON.parse(opts.body), headers: opts.headers };
  return {
    ok: status === 200, status,
    json: async () => ({ candidates: [{ content: { parts: [{ text: JSON.stringify(payload) }] } }] }),
    text: async () => "error body",
  };
};

test("Gemini の応答(JSON)を読み取れる", async () => {
  const r = await askGemini({
    apiKey: "k", url: "https://paypal-verify.xyz", title: "PayPal ログイン", text: "パスワードを入力",
    fetchFn: fakeFetch({ verdict: "phishing", confidence: 95, reasons: ["ドメインが公式ではない"] }),
  });
  assert.equal(r.verdict, "phishing");
  assert.equal(fakeFetch.last.headers["x-goog-api-key"], "k");
  assert.match(fakeFetch.last.url, /gemini-3.5-flash-lite:generateContent$/);
  assert.equal(fakeFetch.last.body.generationConfig.responseMimeType, "application/json");
  assert.match(fakeFetch.last.body.contents[0].parts[0].text, /PayPal ログイン/);
});

test("APIキーなし・エラー時は例外", async () => {
  await assert.rejects(askGemini({ url: "https://a.com" }), /APIキー/);
  await assert.rejects(askGemini({ apiKey: "k", url: "https://a.com", fetchFn: fakeFetch({}, 429) }), /429/);
});

test("ルール判定とAI判定の組み合わせ", () => {
  assert.equal(combine({ level: "caution" }, { verdict: "phishing", confidence: 90 }), "danger");
  assert.equal(combine({ level: "caution" }, { verdict: "legitimate", confidence: 90 }), "safe");
  assert.equal(combine({ level: "safe" }, { verdict: "suspicious", confidence: 60 }), "caution");
  assert.equal(combine({ level: "danger" }, { verdict: "legitimate", confidence: 99 }), "caution");
  assert.equal(combine({ level: "safe" }, null), "safe");
});
