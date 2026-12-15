# Phishing Guard

開いたページのURLを調べて、フィッシングサイトの可能性があれば警告するChrome拡張機能です。
外部サーバーへの通信はせず、判定はすべてブラウザ内で行います。

## できること

- **自動チェック**: ページを開くたびにURLを判定し、アイコンのバッジで表示（`!` = 注意、`危` = 危険）
- **警告画面**: 危険度が高いと、ページの上に赤い警告を出す（「戻る」「続行」「信頼する」を選べる）
- **手動チェック**: アイコンをクリックし、気になるURLを貼り付けて判定
- **信頼済みリスト**: 誤検知したサイトを登録して、以後は警告しない

## 判定の仕組み

フィッシング研究で広く使われているURLの特徴（UCI Phishing Websites Dataset など）を参考に、点数を足していきます。
0〜29点は安全、30〜59点は注意、60点以上は危険です。

| 項目 | 例 |
|---|---|
| IPアドレスの直書き | `http://45.67.89.10/login` |
| URL内の `@` で接続先を偽装 | `http://www.paypal.com@evil.example/` |
| ブランド名を名乗る非公式ドメイン | `paypal-account-verify.xyz` |
| 綴りが似たドメイン | `amazom.com`, `amaz0n` |
| 見た目が同じ別の文字（Punycode） | `xn--pypal-4ve.com`（キリル文字の `а`） |
| 公式ドメインの埋め込み | `smbc.co.jp.account-confirm.cn` |
| 悪用が多いドメイン末尾 | `.tk` `.xyz` `.top` など |
| 短縮URL、HTTP、長すぎるURL、サブドメインが多すぎる、など | |
| ページ内容 | HTTPでのパスワード入力、別ドメインへ送るフォーム |

PayPal、Amazon、Apple、Microsoftなどの海外大手に加え、楽天、三菱UFJ、三井住友、みずほ、ゆうちょ、ヤマト、佐川、ドコモ、メルカリ、PayPayなど、国内で狙われやすいブランドを登録しています（`src/detector.js` の `BRANDS`）。

## Gemini API によるAI判定

ルール判定に加えて、Google の Gemini API にURLとページの内容を読ませて判定できます。

1. https://aistudio.google.com/apikey で APIキーを発行（無料）
2. 拡張機能のアイコンをクリックし、「⚙ 設定」にキーを入れて保存
3. 「🤖 Gemini で判定」ボタンで判定。「自動で判定」をオンにすると、「注意」「危険」のページだけ自動で Gemini に送ります

Gemini が「フィッシング（自信70%以上）」と判定すると、ルール判定が「注意」でも警告画面を出します。
判定のときは、ページのURL・タイトル・本文の先頭部分が Google に送信されます。

## 実験（ルール判定 vs Gemini）

`data/dataset.csv` に、OpenPhish のフィッシングURL 100件と、Tranco 上位1万サイトから選んだ正規サイト 100件があります。
誤ってクリックしないよう、URLは `hxxp` `[.]` の形に無害化しています。

```bash
node scripts/evaluate.mjs
```

```bash
GEMINI_API_KEY=あなたのキー node scripts/evaluate.mjs
```

結果は `results/` に保存されます。Gemini には URL だけを送り、フィッシングページそのものは開きません。

## 自作AIモデルと継続学習

| 段階 | 中身 | ファイル |
|---|---|---|
| データ自動収集 | JPCERT/CC の日本向けフィッシングURL（毎月）・OpenPhish（毎日）・正規サイト（Tranco 上位サイトを巡回） | `ml/collect_phishing.py`, `ml/collect_legit.py` |
| AI開発 | URL の3〜5文字の並び（TF-IDF）＋ロジスティック回帰。JSON に書き出し、拡張機能の中（JS）で動かす | `ml/model.py`, `src/ml-model.js` |
| 継続学習 | 毎月、直近12か月のデータで学び直す（GitHub Actions） | `ml/train_latest.py`, `.github/workflows/collect-and-train.yml` |
| 長期的な性能評価 | 2023-01〜2026-07 を3か月ごとに評価 | `ml/longterm_eval.py` → `results/longterm.*` |

### 長期評価の結果（JPCERT/CC データ、しきい値 0.5）

| モデル | 平均検出率 | 2023-01 | 2026-07 | 正規URLの誤検知 |
|---|---|---|---|---|
| A. 2022年のデータで1回だけ学習 | 87.7% | 95.6% | 70.2% | 4.1% |
| B. 毎月学び直す（継続学習） | **96.7%** | 95.2% | **94.6%** | 5.6%（平均） |
| P. 公開モデル（pirocheto/phishing-url-detection） | 78.0% | 70.4% | 87.0% | 47.5% |

一度だけ学習したモデルは年を追うごとに見逃しが増える一方、継続学習したモデルは 93% 以上を保った。

### 有名サイトの誤検知への対策

正規URLが日本のサイトに偏っていたため、github.com などの「.com」の有名サイトを危険と判定することがあった（Gemini は正しく「安全」と判定）。そこで次の2つを加えた（`ml/build_top_domains.py`）。

- Tranco のアクセス上位1万サイトのうち、フィッシングに悪用されていないもの（約9,600件）を `model/top-domains.json` にまとめ、拡張機能ではこれらのドメインに自作AIの判定を使わない。github.io・pages.dev・短縮URLなど、誰でもページを置けるサービスは一覧から除く
- ただし Googleフォーム・Googleサイト・Microsoft Forms など、有名サービスの中でも誰でもページを作れる場所は信頼済みにせず、AIで判定する。さらにページを開いたとき、パスワード・カード番号・暗証番号などを聞いていれば「危険」とする（「Google フォームでパスワードを送信しないでください」という決まり文句は除いて調べる）
- これらのトップページも正規URLとして学習に加える。学習に使っていない有名サイト（Tranco 12,001〜14,000位）での誤検知が 69.6% → 12.8% に下がった

## インストール方法（Chrome / Edge）

1. このフォルダ（`phishing-guard`）をPCに置く（zipの場合は展開する）
2. Chromeで `chrome://extensions` を開く（Edgeは `edge://extensions`）
3. 右上の「デベロッパーモード」をオンにする
4. 「パッケージ化されていない拡張機能を読み込む」を押し、`phishing-guard` フォルダを選ぶ

## テスト

```bash
npm test
```

## 注意

- ルールベースの判定なので、すべてのフィッシングを見抜けるわけではありません。正規サイトを誤って警告することもあります。
- localhost や家庭内LAN（192.168.x.x など）は判定しません。

## 今後の拡張案

- Google Safe Browsing API などのブラックリストとの照合
