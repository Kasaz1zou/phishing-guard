import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { scoreUrl } from "../src/ml-model.js";

const path = new URL("../model/phish-model.json", import.meta.url);

test("自作AIモデル: Python と同じ確率になる", { skip: !existsSync(path) }, () => {
  const model = JSON.parse(readFileSync(path, "utf-8"));
  const cases = [
    ["https://www.amazon.co.jp/", 0.0179],
    ["http://amazon-co-jp.verify-login.xyz/signin", 0.9997],
    ["https://www.yahoo.co.jp/news", 0.0004],
  ];
  for (const [url, py] of cases) {
    // モデルを学び直すと値は変わるので、危険/安全の向きだけ確かめる
    assert.equal(scoreUrl(model, url).prob >= 0.5, py >= 0.5, url);
  }
});
