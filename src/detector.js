// フィッシングURL判定ロジック（ブラウザ・Node 共通）
// 判定項目は公開研究（UCI Phishing Websites Dataset の特徴量など）で
// よく使われるURLベースの特徴を参考にしている。

// 2階層のパブリックサフィックス（登録ドメイン抽出用の簡易リスト）
const MULTI_SUFFIXES = new Set([
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp", "ad.jp",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
  "com.br", "com.cn", "com.tw", "com.hk", "co.kr", "co.nz", "co.in", "com.sg",
]);

// 有名サービスの中でも、誰でもページやフォームを作れる場所（偽サイトの置き場所になる）
const USER_CONTENT = [
  ["sites.google.com"], ["docs.google.com", "/forms"], ["forms.gle"], ["script.google.com"],
  ["script.googleusercontent.com"], ["drive.google.com"], ["storage.googleapis.com"],
  ["forms.office.com"], ["forms.microsoft.com"], ["onedrive.live.com"], ["1drv.ms"],
  ["notion.site"], ["canva.site"], ["typeform.com"], ["jotform.com"], ["paper.dropbox.com"],
];

/** 誰でも作れるページ（Googleフォームなど）か */
export function isUserContent(url) {
  let u;
  try { u = new URL(url); } catch { return false; }
  const host = u.hostname.toLowerCase();
  return USER_CONTENT.some(([h, path]) =>
    (host === h || host.endsWith("." + h)) && (!path || u.pathname.startsWith(path)));
}

// 正規ドメイン（ブランド名 → 正規の登録ドメイン）
const BRANDS = {
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  icloud: ["icloud.com", "apple.com"],
  amazon: ["amazon.com", "amazon.co.jp", "amazonaws.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
  office365: ["office.com", "microsoft.com"],
  outlook: ["outlook.com", "live.com", "microsoft.com"],
  google: ["google.com", "google.co.jp", "googleusercontent.com"],
  gmail: ["google.com", "gmail.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  netflix: ["netflix.com"],
  rakuten: ["rakuten.co.jp", "rakuten.com", "rakuten-card.co.jp", "rakuten-bank.co.jp"],
  mufg: ["mufg.jp", "bk.mufg.jp"],
  smbc: ["smbc.co.jp", "smbc-card.com"],
  mizuho: ["mizuhobank.co.jp", "mizuho-fg.co.jp"],
  yucho: ["jp-bank.japanpost.jp", "japanpost.jp"],
  japanpost: ["japanpost.jp", "post.japanpost.jp"],
  jcb: ["jcb.co.jp"],
  aeon: ["aeon.co.jp", "aeon.com"],
  docomo: ["docomo.ne.jp", "nttdocomo.co.jp"],
  softbank: ["softbank.jp", "softbank.co.jp"],
  kuronekoyamato: ["kuronekoyamato.co.jp"],
  sagawa: ["sagawa-exp.co.jp"],
  mercari: ["mercari.com", "mercari.jp"],
  paypay: ["paypay.ne.jp"],
  line: ["line.me", "line.biz"],
  eki: ["eki-net.com"],
  etc: ["etc-meisai.jp"],
};

// 悪用が多いTLD
const SUSPICIOUS_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "link",
  "work", "rest", "fit", "cn", "icu", "buzz", "monster", "cyou", "sbs", "cfd", "shop",
]);

// 短縮URLサービス
const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "x.gd", "t.ly",
]);

const KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "account", "update",
  "secure", "security", "confirm", "banking", "password", "wallet", "unlock",
  "suspend", "restrict", "billing", "payment",
];

export function getRegisteredDomain(host) {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_SUFFIXES.has(last2)) return parts.slice(-3).join(".");
  return last2;
}

function isIp(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[") || /^0x[0-9a-f]+$/i.test(host);
}

// localhost や家庭内LAN（ルーター設定画面など）は判定しない
function isLocal(host) {
  if (host === "localhost" || host.endsWith(".localhost") || host === "[::1]") return true;
  const m = host.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[a.length][b.length];
}

// 見た目が似た文字を正規化（0→o, 1→l など）
function deconfuse(s) {
  return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
    .replace(/5/g, "s").replace(/rn/g, "m").replace(/vv/g, "w");
}


// Punycode（RFC 3492）デコード
function punyDecode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const out = [];
  let i = 0, n = 128, bias = 72;
  const basic = input.lastIndexOf("-");
  for (let j = 0; j < Math.max(basic, 0); j++) out.push(input.charCodeAt(j));
  const adapt = (delta, num, first) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / num);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
    return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      const c = input.charCodeAt(idx++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

// 見た目がラテン文字に似たキリル文字などをASCIIに寄せる
const HOMOGLYPHS = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "ԁ": "d", "ɡ": "g", "ѕ": "s", "һ": "h", "ӏ": "l", "ο": "o", "α": "a", "ν": "v" };
function toAsciiLookalike(label) {
  return [...label.normalize("NFKD")].map((c) => HOMOGLYPHS[c] ?? c)
    .join("").replace(/[\u0300-\u036f]/g, "");
}

const ALL_OFFICIAL = new Set(Object.values(BRANDS).flat());

function isOfficial(regDomain) {
  return ALL_OFFICIAL.has(regDomain);
}

/**
 * URLを判定する
 * @returns {{score:number, level:"safe"|"caution"|"danger"|"skip", reasons:{text:string, weight:number}[], host?:string}}
 */
export function analyzeUrl(urlString, { allowlist = [] } = {}) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    return { score: 0, level: "skip", reasons: [{ text: "URLとして解析できません", weight: 0 }] };
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    return { score: 0, level: "skip", reasons: [{ text: "Webページではないため対象外", weight: 0 }] };
  }

  const host = url.hostname.toLowerCase();
  if (isLocal(host)) {
    return { score: 0, level: "skip", host, reasons: [{ text: "ローカル・家庭内ネットワークのため対象外", weight: 0 }] };
  }
  const reg = getRegisteredDomain(host);
  if (allowlist.includes(reg) || allowlist.includes(host)) {
    return { score: 0, level: "safe", host, reasons: [{ text: "許可リストに登録済み", weight: 0 }] };
  }

  const reasons = [];
  const add = (weight, text) => reasons.push({ text, weight });
  const official = isOfficial(reg);
  const full = urlString.toLowerCase();
  const regLabel = reg.split(".")[0];

  // --- ホスト系 ---
  if (isIp(host)) add(40, "ドメイン名ではなくIPアドレスが使われている");
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    add(35, "国際化ドメイン（Punycode）で見た目を偽装している可能性");
    for (const label of host.split(".").filter((l) => l.startsWith("xn--"))) {
      let decoded;
      try { decoded = punyDecode(label.slice(4)); } catch { continue; }
      const look = toAsciiLookalike(decoded);
      const target = [...ALL_OFFICIAL].find((d) => {
        const o = d.split(".")[0];
        return o.length >= 4 && (look === o || levenshtein(look, o) <= 1);
      });
      if (target) { add(40, `「${decoded}」は公式ドメイン「${target}」に見た目を似せている`); break; }
    }
  }
  const tld = host.split(".").pop();
  if (SUSPICIOUS_TLDS.has(tld)) add(15, `悪用が多いドメイン末尾（.${tld}）`);
  const subdomainCount = host.split(".").length - reg.split(".").length;
  if (subdomainCount >= 3) add(15, `サブドメインが多すぎる（${subdomainCount}階層）`);
  const hyphens = (reg.replace(/^xn--/, "").match(/-/g) || []).length;
  if (hyphens >= 2) add(15, "ドメインにハイフンが多い");
  else if (hyphens === 1 && !official) add(5, "ドメインにハイフンが含まれる");
  if ((regLabel.match(/\d/g) || []).length >= 4) add(10, "ドメインに数字が多い");
  if (url.port && !["80", "443"].includes(url.port)) add(15, `標準外のポート番号（${url.port}）`);
  if (SHORTENERS.has(host)) add(20, "短縮URL（本当の行き先が隠れている）");

  // --- URL全体 ---
  if (url.protocol === "http:") add(15, "暗号化されていない通信（HTTP）");
  if (urlString.length > 100) add(10, "URLが非常に長い");
  if (url.username || url.password || urlString.slice(url.protocol.length + 2).split("/")[0].includes("@"))
    add(40, "URLに「@」が含まれ、本当の接続先を隠している");
  if (url.pathname.includes("//")) add(10, "パス内に「//」があり、別サイトへ転送する可能性");
  const redirectParam = [...url.searchParams.values()].some((v) => /^https?:\/\//i.test(v));
  if (redirectParam) add(10, "パラメータに別のURLが埋め込まれている");

  // --- ブランド偽装 ---
  if (!official) {
    const hostLabels = host.split(".");
    const textToScan = deconfuse((host + url.pathname).toLowerCase());
    for (const [brand, domains] of Object.entries(BRANDS)) {
      // 短い名前（line, aeon など）は区切り文字で囲まれている時だけ数える（online などの誤検知防止）
      const hit = brand.length <= 5
        ? new RegExp(`(^|[.\\-/_])${brand}([.\\-/_]|$)`).test(textToScan) || hostLabels.includes(brand)
        : textToScan.includes(brand);
      if (hit && !domains.includes(reg)) {
        const where = deconfuse(host).includes(brand) ? "ドメイン" : "パス";
        add(where === "ドメイン" ? 40 : 20, `「${brand}」を名乗っているが公式ドメイン（${domains[0]}）ではない（${where}）`);
        break;
      }
    }
    // 公式ドメインをホスト名の一部に埋め込む偽装（例: smbc.co.jp.example.cn）
    const fake = [...ALL_OFFICIAL].find((d) => host.includes(d + ".") || host.includes(d + "-"));
    if (fake) add(30, `公式ドメイン「${fake}」をホスト名の一部に埋め込んでいる`);
    // タイポスクワッティング（似た綴り）
    const normalized = deconfuse(regLabel);
    for (const d of ALL_OFFICIAL) {
      const officialLabel = d.split(".")[0];
      if (officialLabel.length < 5 || officialLabel === regLabel) continue;
      const dist = levenshtein(normalized, officialLabel);
      if (dist <= (officialLabel.length >= 8 ? 2 : 1) || (normalized === officialLabel && regLabel !== officialLabel)) {
        add(45, `公式ドメイン「${d}」と綴りがよく似ている`);
        break;
      }
    }
  }

  // --- キーワード ---
  if (!official) {
    const hits = KEYWORDS.filter((k) => full.includes(k));
    if (hits.length >= 2) add(15, `ログイン・認証を促す単語が多い（${hits.slice(0, 3).join(", ")}）`);
    else if (hits.length === 1) add(5, `ログイン・認証を促す単語（${hits[0]}）`);
  }

  const score = Math.min(100, reasons.reduce((s, r) => s + r.weight, 0));
  const level = score >= 60 ? "danger" : score >= 30 ? "caution" : "safe";
  reasons.sort((a, b) => b.weight - a.weight);
  return { score, level, host, reasons, userContent: isUserContent(urlString) };
}

/**
 * ページ内容の判定（content script から集めた情報を使う）
 */
// フォームの決まり文句（「Google フォームでパスワードを送信しないでください」など）は除いて調べる
const SECRET_WORDS = /パスワード|暗証番号|カード番号|セキュリティコード|有効期限|口座番号|ワンタイム|password|passcode|card number|cvv|cvc|security code|one-time/i;
const FORM_NOTICE = /(google\s*フォーム|google forms?)[^。.]{0,30}(パスワード|passwords?)[^。.]*[。.]?|never submit passwords[^.]*\.?/gi;

export function analyzePage(pageInfo, urlResult) {
  const extra = [];
  if (urlResult.userContent) {
    const text = `${pageInfo.title || ""} ${pageInfo.text || ""}`.replace(FORM_NOTICE, " ");
    if (pageInfo.hasPassword || SECRET_WORDS.test(text))
      extra.push({ text: "誰でも作れるページ（Googleフォームなど）で、パスワードやカード番号を聞いている", weight: 60 });
  }
  if (pageInfo.hasPassword && pageInfo.protocol === "http:")
    extra.push({ text: "暗号化されていないページでパスワードを入力させようとしている", weight: 30 });
  if (pageInfo.externalFormActions > 0 && pageInfo.hasPassword)
    extra.push({ text: "入力内容を別のドメインへ送信するフォームがある", weight: 25 });
  if (!extra.length) return urlResult;
  const reasons = [...urlResult.reasons, ...extra].sort((a, b) => b.weight - a.weight);
  const score = Math.min(100, reasons.reduce((s, r) => s + r.weight, 0));
  const level = score >= 60 ? "danger" : score >= 30 ? "caution" : "safe";
  return { ...urlResult, score, level, reasons };
}
