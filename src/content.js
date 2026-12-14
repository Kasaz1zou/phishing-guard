// ページ内の情報を集めて判定を依頼し、危険なら警告を表示する
(() => {
  if (window.top !== window) return; // iframe内では動かさない

  function collect() {
    const forms = [...document.forms];
    const here = location.hostname;
    const externalFormActions = forms.filter((f) => {
      try {
        const action = new URL(f.getAttribute("action") || "", location.href);
        return action.hostname && action.hostname !== here;
      } catch { return false; }
    }).length;
    return {
      protocol: location.protocol,
      hasPassword: !!document.querySelector('input[type="password"]'),
      externalFormActions,
    };
  }

  function showWarning(result) {
    if (document.getElementById("pg-warning-root")) return;
    const root = document.createElement("div");
    root.id = "pg-warning-root";
    const shadow = root.attachShadow({ mode: "closed" });
    const items = result.reasons.slice(0, 5).map((r) => `<li>${escapeHtml(r.text)}</li>`).join("");
    shadow.innerHTML = `
      <style>
        .ov{position:fixed;inset:0;z-index:2147483647;background:rgba(120,0,0,.92);
            display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif}
        .box{background:#fff;color:#222;max-width:520px;width:90%;border-radius:12px;padding:28px;box-shadow:0 10px 40px rgba(0,0,0,.4)}
        h1{margin:0 0 8px;font-size:22px;color:#c62828}
        .score{font-size:14px;color:#555;margin-bottom:12px}
        ul{padding-left:20px;margin:0 0 20px;font-size:14px;line-height:1.6}
        .btns{display:flex;gap:10px;flex-wrap:wrap}
        button{border:0;border-radius:8px;padding:10px 16px;font-size:14px;cursor:pointer}
        .back{background:#c62828;color:#fff;font-weight:bold;flex:1}
        .go{background:#eee;color:#333}
      </style>
      <div class="ov"><div class="box">
        <h1>⚠ フィッシングサイトの可能性があります</h1>
        <div class="score">危険度 ${result.score} / 100　（${escapeHtml(location.hostname)}）</div>
        <ul>${items}</ul>
        <div class="btns">
          <button class="back">安全なページに戻る</button>
          <button class="go">理解して続行</button>
          <button class="go allow">このサイトを信頼する</button>
        </div>
      </div></div>`;
    shadow.querySelector(".back").onclick = () => {
      if (history.length > 1) history.back(); else location.href = "about:blank";
    };
    shadow.querySelector(".go:not(.allow)").onclick = () => root.remove();
    shadow.querySelector(".allow").onclick = () => {
      chrome.runtime.sendMessage({ type: "allow", url: location.href }, () => root.remove());
    };
    document.documentElement.appendChild(root);
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  chrome.runtime.sendMessage({ type: "pageInfo", info: collect() }, (result) => {
    if (result && result.level === "danger") showWarning(result);
  });
})();
