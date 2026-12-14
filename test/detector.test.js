import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeUrl, analyzePage, getRegisteredDomain } from "../src/detector.js";

const level = (u) => analyzeUrl(u).level;

test("正規サイトは安全", () => {
  for (const u of [
    "https://www.google.com/search?q=test",
    "https://www.amazon.co.jp/dp/B000000",
    "https://github.com/",
    "https://www.rakuten.co.jp/",
    "https://www.paypal.com/signin",
    "https://login.microsoftonline.com/common/oauth2",
    "https://ja.wikipedia.org/wiki/フィッシング",
    "https://www.yahoo.co.jp/",
    "https://www.onlinebank-sample.co.jp/",
    "https://news.line.me/",
  ]) assert.equal(level(u), "safe", u);
});

test("典型的なフィッシングURLは危険", () => {
  for (const u of [
    "http://45.67.89.10/paypal/login.php",
    "https://paypal-account-verify.xyz/signin",
    "https://amaz0n.co.jp-secure-login.top/",
    "http://www.paypal.com@evil.example/login",
    "https://rakuten-card.security-update.tk/login",
    "https://xn--pypal-4ve.com/signin",
    "https://amazom.com/verify-account",
    "https://smbc.co.jp.account-confirm.cn/login",
  ]) assert.equal(level(u), "danger", `${u} → ${JSON.stringify(analyzeUrl(u))}`);
});

test("短縮URLやHTTPは注意以上になりうる", () => {
  assert.notEqual(level("http://bit.ly/abc"), "safe");
});

test("許可リスト", () => {
  const r = analyzeUrl("https://paypal-account-verify.xyz/signin", { allowlist: ["paypal-account-verify.xyz"] });
  assert.equal(r.level, "safe");
});

test("http/https以外は対象外", () => {
  assert.equal(level("chrome://extensions"), "skip");
  assert.equal(level("not a url"), "skip");
});

test("ローカル・家庭内LANは対象外", () => {
  assert.equal(level("http://192.168.1.1/login"), "skip");
  assert.equal(level("http://localhost:3000/"), "skip");
});

test("登録ドメイン抽出", () => {
  assert.equal(getRegisteredDomain("www.amazon.co.jp"), "amazon.co.jp");
  assert.equal(getRegisteredDomain("a.b.example.com"), "example.com");
});

test("HTTPでのパスワード入力は加点", () => {
  const base = analyzeUrl("http://example.com/login");
  const r = analyzePage({ protocol: "http:", hasPassword: true, externalFormActions: 1 }, base);
  assert.equal(r.level, "danger");
});
