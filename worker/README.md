# Gemini 中継サーバー（Cloudflare Workers）

スマホ用ページを使う人が、自分の APIキーなしで Gemini の二段構えを使えるようにするための中継サーバーです。
APIキーは Cloudflare の中にだけ保存され、ページや GitHub には出ません。

## 設定のしかた（ブラウザだけでできます・無料）

1. https://dash.cloudflare.com/sign-up で Cloudflare アカウントを作る
2. 左のメニュー「Workers & Pages」→「作成」→「Hello World から始める」→ 名前を `phishing-guard-gemini` にして「デプロイ」
3. 「コードを編集」を押し、中身を全部消して [gemini-proxy.js](gemini-proxy.js) の中身を貼り付け →「デプロイ」
4. Worker の画面に戻り「設定」→「変数とシークレット」→「追加」
   - 種類：**シークレット**
   - 名前：`GEMINI_API_KEY`（小文字の `gemini_api_key` でも可）
   - 値：Gemini の APIキー
   - 「デプロイ」を押して保存
5. 表示される URL（`https://phishing-guard-gemini.kasaz1zou.workers.dev/`）を `index.html` の `PROXY_URL` に書く（設定済み）

## 注意

- Gemini の APIキーは、**課金（請求先アカウント）を設定していない**プロジェクトのものを使う。
  そうすれば、もし大量に使われても無料枠が尽きるだけで、お金はかからない。
- 呼び出せるのは `ALLOWED_ORIGINS` に書いたページからだけ。送れるのは URL だけで、質問文はサーバー側で作る。
