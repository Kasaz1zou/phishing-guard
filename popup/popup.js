const LABEL = {
  safe: "✅ 安全そうです",
  caution: "⚠ 注意が必要です",
  danger: "⛔ 危険な可能性が高い",
  skip: "— 判定対象外のページ",
};

const send = (msg) => new Promise((res) => chrome.runtime.sendMessage(msg, res));

function renderResult(container, result, { withScore = true } = {}) {
  container.innerHTML = "";
  const status = document.createElement("div");
  status.className = `status ${result.level}`;
  status.textContent = LABEL[result.level] + (withScore && result.level !== "skip" ? `（危険度 ${result.score}）` : "");
  container.appendChild(status);
  const ul = document.createElement("ul");
  for (const r of result.reasons.filter((r) => r.weight > 0 || result.level === "skip").slice(0, 6)) {
    const li = document.createElement("li");
    li.textContent = r.text;
    ul.appendChild(li);
  }
  if (!ul.children.length && result.level === "safe") {
    const li = document.createElement("li");
    li.textContent = "怪しい特徴は見つかりませんでした";
    ul.appendChild(li);
  }
  container.appendChild(ul);
}

async function loadCurrent() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let result = await send({ type: "getResult", tabId: tab.id });
  if (!result) result = await send({ type: "checkUrl", url: tab.url });

  const status = document.getElementById("status");
  status.className = `status ${result.level}`;
  status.textContent = LABEL[result.level] + (result.level !== "skip" ? `（危険度 ${result.score}）` : "");
  document.getElementById("host").textContent = result.host || "";

  const reasons = document.getElementById("reasons");
  reasons.innerHTML = "";
  const shown = result.reasons.filter((r) => r.weight > 0 || result.level === "skip");
  if (!shown.length) shown.push({ text: "怪しい特徴は見つかりませんでした" });
  for (const r of shown.slice(0, 6)) {
    const li = document.createElement("li");
    li.textContent = r.text;
    reasons.appendChild(li);
  }

  const allowBtn = document.getElementById("allowBtn");
  if (result.level === "caution" || result.level === "danger") {
    allowBtn.hidden = false;
    allowBtn.onclick = async () => {
      await send({ type: "allow", url: tab.url });
      await loadCurrent();
      await loadAllowlist();
      allowBtn.hidden = true;
    };
  }
}

async function loadAllowlist() {
  const list = await send({ type: "getAllowlist" });
  const ul = document.getElementById("allowlist");
  ul.innerHTML = "";
  if (!list.length) {
    ul.innerHTML = '<li class="empty">なし</li>';
    return;
  }
  for (const domain of list) {
    const li = document.createElement("li");
    const span = document.createElement("span");
    span.textContent = domain;
    const btn = document.createElement("button");
    btn.textContent = "削除";
    btn.onclick = async () => {
      await send({ type: "removeAllow", domain });
      loadAllowlist();
    };
    li.append(span, btn);
    ul.appendChild(li);
  }
}

document.getElementById("checkForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  let url = document.getElementById("urlInput").value.trim();
  if (!url) return;
  if (!/^[a-z]+:\/\//i.test(url)) url = "http://" + url;
  const result = await send({ type: "checkUrl", url });
  renderResult(document.getElementById("manualResult"), result);
});

loadCurrent();
loadAllowlist();
