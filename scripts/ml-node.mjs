// 公開機械学習モデル（pirocheto/phishing-url-detection）を Node で動かす
// モデル: https://huggingface.co/pirocheto/phishing-url-detection （MITライセンス）
// model/model.onnx が無ければ Hugging Face から取得する。

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import ort from "onnxruntime-node";

const MODEL_URL = "https://huggingface.co/pirocheto/phishing-url-detection/resolve/main/model.onnx";
const modelPath = new URL("../model/model.onnx", import.meta.url);

export async function createMlScorer() {
  if (!existsSync(modelPath)) {
    console.log("公開モデルをダウンロードしています（約23MB）…");
    mkdirSync(new URL("../model/", import.meta.url), { recursive: true });
    const res = await fetch(MODEL_URL);
    if (!res.ok) throw new Error(`モデルの取得に失敗: ${res.status}`);
    writeFileSync(modelPath, Buffer.from(await res.arrayBuffer()));
  }
  const session = await ort.InferenceSession.create(modelPath.pathname);
  // URLの配列 → フィッシングである確率（0〜1）の配列
  return async (urls) => {
    const out = await session.run({ inputs: new ort.Tensor("string", urls, [urls.length]) });
    const p = out.probabilities.data; // [正規の確率, フィッシングの確率] が URL ごとに並ぶ
    return urls.map((_, i) => p[i * 2 + 1]);
  };
}
