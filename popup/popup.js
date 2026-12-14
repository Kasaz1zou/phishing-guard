import { combine } from "../src/gemini.js";

const LABEL = {
  safe: "✅ 安全そうです",
  caution: "⚠ 注意が必要です",
  danger: "⛔ 危険な可能性が高い",
  skip: "— 判定対象外のページ",
};
const AI_LABEL = { phishing: "フィッシング", suspicious: "怪しい", legitimate: "正規サイト" };

const $ = (id) => document.getElementById(id);
const send = (msg) => new Promise((res) => chrome.runtime.sendMessage(msg, res));
const el = (tag, props = {}, children = []) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...children);
  return e;
};

function reasonList(result) {
  const shown = result.reasons.filter((r) => r.weight > 0 || result.level === "skip");
  if (!shown.length) shown.push({ text: "怪しい特徴は見つかりませんでした" });
  return shown.slice(0, 6).map((r) => el("li", { textContent: r.text }));
}

function statusText(level, score) {
  return LABEL[level] + (level !== "skip" && score != null ? `（危険度 ${score}）` : "");
}

function renderAi(container, { ai, aiError }, ruleResult) {
  container.replaceChildren();
  if (aiError) {
    container.append(el("div", { className: "ai-box error", textContent: aiError }));
    return;
  }
  if (!ai) return;
  const box = el("div", { className: `ai-box ${ai.verdict}` }, [
    el("div", { className: "verdict", textContent: `🤖 Gemini: ${AI_LABEL[ai.verdict] || ai.verdict}（自信 ${ai.confidence}%）` }),
  ]);
  if (ai.impersonated_brand) box.append(el("div", { textContent: `なりすまし先: ${ai.impersonated_brand}` }));
  box.append(el("ul", {}, (ai.reasons || []).slice(0, 3).map((r) => el("li", { textContent: r }))));
  if (ruleResult) {
    const final = combine(ruleResult, ai);
    box.append(el("div", { className: "final", textContent: `総合判定: ${LABEL[final]}` }));
  }
  container.append(box);
}

let currentTab;

async function loadCurrent() {
  [currentTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let result = await send({ type: "getResult", tabId: currentTab.id });
  if (!result) result = await send({ type: "checkUrl", url: currentTab.url });

  $("status").className = `status ${result.level}`;
  $("status").textContent = statusText(result.level, result.score);
  $("host").textContent = result.host || "";
  $("reasons").replaceChildren(...reasonList(result));
  $("aiBtn").hidden = result.level === "skip";
  renderAi($("aiResult"), result, result);

  $("allowBtn").hidden = !["caution", "danger"].includes(result.level);
}

$("aiBtn").onclick = async () => {
  const { apiKey } = await send({ type: "getSettings" });
  if (!apiKey) {
    renderAi($("aiResult"), { aiError: "下の「⚙ 設定」で Gemini APIキーを入力してください" });
    document.querySelector("details").open = true;
    return;
  }
  $("aiBtn").disabled = true;
  $("aiBtn").textContent = "🤖 判定中…";
  const result = await send({ type: "runAi", tabId: currentTab.id });
  $("aiBtn").disabled = false;
  $("aiBtn").textContent = "🤖 Gemini で判定";
  if (result) renderAi($("aiResult"), result, result);
};

$("allowBtn").onclick = async () => {
  await send({ type: "allow", url: currentTab.url });
  await loadCurrent();
  await loadAllowlist();
};

$("checkForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  let url = $("urlInput").value.trim();
  if (!url) return;
  if (!/^[a-z]+:\/\//i.test(url)) url = "http://" + url;
  const result = await send({ type: "checkUrl", url });
  const box = $("manualResult");
  box.replaceChildren(
    el("div", { className: `status ${result.level}`, textContent: statusText(result.level, result.score) }),
    el("ul", {}, reasonList(result)),
  );
  if ($("manualAi").checked && result.level !== "skip") {
    const aiArea = el("div", { textContent: "🤖 Gemini で判定中…" });
    box.append(aiArea);
    renderAi(aiArea, await send({ type: "checkUrlAi", url }), result);
  }
});

async function loadSettings() {
  const s = await send({ type: "getSettings" });
  $("apiKey").value = s.apiKey;
  $("model").value = s.model;
  $("autoAi").checked = s.autoAi;
}

$("saveSettings").onclick = async () => {
  await send({ type: "saveSettings", settings: {
    apiKey: $("apiKey").value.trim(),
    model: $("model").value.trim() || "gemini-3.5-flash-lite",
    autoAi: $("autoAi").checked,
  } });
  $("saved").textContent = "保存しました";
  setTimeout(() => ($("saved").textContent = ""), 1500);
};

async function loadAllowlist() {
  const { allowlist } = await send({ type: "getSettings" });
  const ul = $("allowlist");
  if (!allowlist.length) return ul.replaceChildren(el("li", { className: "empty", textContent: "なし" }));
  ul.replaceChildren(...allowlist.map((domain) => {
    const btn = el("button", { textContent: "削除" });
    btn.onclick = async () => { await send({ type: "removeAllow", domain }); loadAllowlist(); };
    return el("li", {}, [el("span", { textContent: domain }), btn]);
  }));
}

loadCurrent();
loadSettings();
loadAllowlist();
