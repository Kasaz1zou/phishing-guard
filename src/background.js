import { analyzeUrl, analyzePage, getRegisteredDomain } from "./detector.js";
import { askGemini, combine, DEFAULT_MODEL } from "./gemini.js";
import { loadModel, loadTrusted, scoreUrl } from "./ml-model.js";

const BADGE = {
  safe: { text: "", color: "#2e7d32" },
  caution: { text: "!", color: "#f9a825" },
  danger: { text: "危", color: "#c62828" },
  skip: { text: "", color: "#9e9e9e" },
};

const results = new Map(); // tabId -> { url, ...ruleResult, page, ai, aiError, finalLevel }

async function getSettings() {
  const s = await chrome.storage.local.get(["allowlist", "apiKey", "model", "autoAi"]);
  return { allowlist: s.allowlist || [], apiKey: s.apiKey || "", model: s.model || DEFAULT_MODEL, autoAi: !!s.autoAi };
}

function setBadge(tabId, level) {
  const b = BADGE[level] || BADGE.skip;
  chrome.action.setBadgeText({ tabId, text: b.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
}

// ルール判定に、自作AIモデルの判定を合わせる
async function analyzeWithModel(url, allowlist) {
  const result = analyzeUrl(url, { allowlist });
  if (result.level === "skip" || result.reasons.some((r) => r.text === "許可リストに登録済み")) return result;
  try {
    // アクセス上位の有名サイト（github.com など）は、AIモデルの判定を使わない
    // ただし Googleフォームなど誰でも作れるページは、有名サイト上でも判定する
    const trusted = await loadTrusted();
    if (!result.userContent && trusted.has(getRegisteredDomain(result.host))) {
      result.trusted = true;
      return result;
    }
    const { prob } = scoreUrl(await loadModel(), url);
    const mlScore = Math.round(prob * 100);
    result.mlProb = prob;
    if (mlScore >= 30) {
      result.reasons.unshift({ text: `AIモデル：過去のフィッシングURLとの似かたから、危険度 ${mlScore}%`, weight: mlScore });
    }
    result.score = Math.max(result.score, mlScore);
    result.level = result.score >= 60 ? "danger" : result.score >= 30 ? "caution" : "safe";
  } catch (e) {
    console.warn("AIモデルを読み込めませんでした", e);
  }
  return result;
}

async function checkTab(tabId, url) {
  const { allowlist } = await getSettings();
  const result = await analyzeWithModel(url, allowlist);
  const entry = { url, ...result, finalLevel: result.level };
  results.set(tabId, entry);
  setBadge(tabId, result.level);
  return entry;
}

// Gemini で判定して結果を保存する
async function runAi(tabId) {
  const entry = results.get(tabId);
  if (!entry || entry.level === "skip") return entry;
  const { apiKey, model } = await getSettings();
  try {
    entry.ai = await askGemini({
      apiKey, model, url: entry.url,
      title: entry.page?.title, text: entry.page?.text, forms: entry.page,
    });
    entry.aiError = null;
  } catch (e) {
    entry.aiError = e.message;
  }
  entry.finalLevel = combine(entry, entry.ai);
  setBadge(tabId, entry.finalLevel);
  return entry;
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url) checkTab(tabId, info.url);
  else if (info.status === "loading" && tab.url) checkTab(tabId, tab.url);
});
chrome.tabs.onRemoved.addListener((tabId) => results.delete(tabId));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg.type === "pageInfo" && sender.tab) {
      const tabId = sender.tab.id;
      const base = await checkTab(tabId, sender.tab.url);
      if (base.level === "skip") return sendResponse(base);
      const page = analyzePage(msg.info, base);
      const entry = { ...base, ...page, page: msg.info, finalLevel: page.level };
      results.set(tabId, entry);
      setBadge(tabId, entry.finalLevel);

      // 自動AI判定: 注意・危険のページだけ Gemini に送る（安全なページの情報は送らない）
      const { autoAi, apiKey } = await getSettings();
      if (autoAi && apiKey && entry.level !== "safe") await runAi(tabId);
      sendResponse(results.get(tabId));
    } else if (msg.type === "runAi") {
      sendResponse(await runAi(msg.tabId));
    } else if (msg.type === "getResult") {
      sendResponse(results.get(msg.tabId) || null);
    } else if (msg.type === "checkUrl") {
      const { allowlist } = await getSettings();
      sendResponse(await analyzeWithModel(msg.url, allowlist));
    } else if (msg.type === "checkUrlAi") {
      const { apiKey, model } = await getSettings();
      try { sendResponse({ ai: await askGemini({ apiKey, model, url: msg.url }) }); }
      catch (e) { sendResponse({ aiError: e.message }); }
    } else if (msg.type === "allow") {
      const { allowlist } = await getSettings();
      const reg = getRegisteredDomain(new URL(msg.url).hostname);
      if (!allowlist.includes(reg)) allowlist.push(reg);
      await chrome.storage.local.set({ allowlist });
      sendResponse({ ok: true, domain: reg });
    } else if (msg.type === "removeAllow") {
      const allowlist = (await getSettings()).allowlist.filter((d) => d !== msg.domain);
      await chrome.storage.local.set({ allowlist });
      sendResponse({ ok: true });
    } else if (msg.type === "getSettings") {
      sendResponse(await getSettings());
    } else if (msg.type === "saveSettings") {
      await chrome.storage.local.set(msg.settings);
      sendResponse({ ok: true });
    }
  })();
  return true; // 非同期応答
});
