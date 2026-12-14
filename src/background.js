import { analyzeUrl, analyzePage, getRegisteredDomain } from "./detector.js";

const BADGE = {
  safe: { text: "", color: "#2e7d32" },
  caution: { text: "!", color: "#f9a825" },
  danger: { text: "危", color: "#c62828" },
  skip: { text: "", color: "#9e9e9e" },
};

const results = new Map(); // tabId -> result

async function getAllowlist() {
  const { allowlist = [] } = await chrome.storage.local.get("allowlist");
  return allowlist;
}

function setBadge(tabId, level) {
  const b = BADGE[level] || BADGE.skip;
  chrome.action.setBadgeText({ tabId, text: b.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
}

async function checkTab(tabId, url) {
  const result = analyzeUrl(url, { allowlist: await getAllowlist() });
  results.set(tabId, { url, ...result });
  setBadge(tabId, result.level);
  return result;
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url || info.status === "loading") checkTab(tabId, info.url || tab.url);
});
chrome.tabs.onRemoved.addListener((tabId) => results.delete(tabId));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg.type === "pageInfo" && sender.tab) {
      const base = await checkTab(sender.tab.id, sender.tab.url);
      const final = base.level === "skip" ? base : analyzePage(msg.info, base);
      results.set(sender.tab.id, { url: sender.tab.url, ...final });
      setBadge(sender.tab.id, final.level);
      sendResponse(final);
    } else if (msg.type === "getResult") {
      sendResponse(results.get(msg.tabId) || null);
    } else if (msg.type === "checkUrl") {
      sendResponse(analyzeUrl(msg.url, { allowlist: await getAllowlist() }));
    } else if (msg.type === "allow") {
      const allowlist = await getAllowlist();
      const host = new URL(msg.url).hostname;
      const reg = getRegisteredDomain(host);
      if (!allowlist.includes(reg)) allowlist.push(reg);
      await chrome.storage.local.set({ allowlist });
      sendResponse({ ok: true, domain: reg });
    } else if (msg.type === "removeAllow") {
      const allowlist = (await getAllowlist()).filter((d) => d !== msg.domain);
      await chrome.storage.local.set({ allowlist });
      sendResponse({ ok: true });
    } else if (msg.type === "getAllowlist") {
      sendResponse(await getAllowlist());
    }
  })();
  return true; // 非同期応答
});
