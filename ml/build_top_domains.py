"""よく使われる正規サイトの一覧（信頼済みドメイン）を作る

Tranco のアクセス上位サイトのうち、フィッシングに悪用されていないものを model/top-domains.json に書き出す。
拡張機能は、この一覧にあるドメインでは自作AIの判定を使わない（.com などの見た目だけで誤検知しないため）。

除くもの:
  - 誰でもページを公開できるサービスや短縮URL（github.io, pages.dev, bit.ly など）
  - 集めたフィッシングURLに5回以上出てきたドメイン

使い方: python ml/build_top_domains.py [Tranco の top-1m.csv]   （省略するとダウンロードする）
"""
import collections, csv, io, json, sys, urllib.parse, urllib.request, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "model" / "top-domains.json"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
N_TOP = 10000
MIN_PHISH = 5

# src/detector.js の MULTI_SUFFIXES と同じ
MULTI_SUFFIXES = {
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp", "ad.jp",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.br", "com.cn", "com.tw", "com.hk", "co.kr", "co.nz", "co.in", "com.sg",
}

# 誰でもページを置ける・転送できるサービス（フィッシングの置き場所になりやすい）
HOSTING = {
    "github.io", "githubusercontent.com", "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app",
    "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com", "glitch.me", "repl.co", "replit.app",
    "blogspot.com", "blogger.com", "wordpress.com", "weebly.com", "wixsite.com", "wix.com", "square.site",
    "godaddysites.com", "webflow.io", "framer.app", "notion.site", "sites.google.com", "googleusercontent.com",
    "googleapis.com", "translate.goog", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net",
    "azurefd.net", "aliyuncs.com", "myqcloud.com", "ngrok.io", "ngrok-free.app", "duckdns.org", "ddns.net",
    "bit.ly", "tinyurl.com", "cutt.ly", "rebrand.ly", "t.co", "is.gd", "ow.ly", "t.ly", "shorturl.at",
    "lnkd.in", "page.link", "linktr.ee", "me-qr.com", "qrco.de", "forms.gle", "jimdofree.com", "jimdo.com",
    "fc2.com", "sakura.ne.jp", "xsrv.jp", "main.jp", "lolipop.jp", "sendgrid.net", "dropbox.com",
    "docs.google.com", "drive.google.com", "1drv.ms", "sharepoint.com", "box.com", "canva.site", "my.canva.site",
}
# フィッシングURLに含まれていても、ドメイン自体は本物の大手サービス（転送などで名前が出るだけ）
KEEP = {"google.com", "linkedin.com", "live.com", "baidu.com", "vk.com", "microsoft.com", "apple.com",
        "yahoo.co.jp", "amazon.co.jp", "amazon.com", "facebook.com", "instagram.com", "youtube.com"}


def registered_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    return ".".join(parts[-3:]) if ".".join(parts[-2:]) in MULTI_SUFFIXES else ".".join(parts[-2:])


def load_tranco(path=None):
    if path:
        text = Path(path).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(TRANCO_URL, timeout=120) as r:
            z = zipfile.ZipFile(io.BytesIO(r.read()))
            text = z.read(z.namelist()[0]).decode("utf-8")
    out = []
    for line in text.splitlines():
        if "," in line:
            out.append(line.split(",", 1)[1].strip().lower())
        if len(out) >= N_TOP:
            break
    return out


def phishing_domain_counts():
    cnt = collections.Counter()
    for f in list((ROOT / "data" / "phishing").rglob("*.csv")):
        for row in csv.reader(f.open(encoding="utf-8")):
            u = next((x for x in row if x.startswith("h")), None)
            if not u:
                continue
            try:
                host = urllib.parse.urlsplit(u.replace("hxxp", "http", 1).replace("[.]", ".")).hostname or ""
            except ValueError:
                continue
            parts = host.split(".")
            for k in (2, 3):  # sakura.ne.jp のような3つ組も数える
                cnt[".".join(parts[-k:])] += 1
    return cnt


def main():
    top = load_tranco(sys.argv[1] if len(sys.argv) > 1 else None)
    phish = phishing_domain_counts()
    keep, dropped = [], []
    for d in top:
        reg = registered_domain(d)
        if d != reg:  # サブドメインの項目は登録ドメインにまとめる
            d = reg
        if d in HOSTING or (phish[d] >= MIN_PHISH and d not in KEEP):
            dropped.append(d)
        elif d not in keep:
            keep.append(d)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({"source": f"Tranco top {N_TOP}", "domains": sorted(keep)}, separators=(",", ":")) + "\n",
                   encoding="utf-8")
    print(f"信頼済みドメイン {len(keep):,} 件 → {OUT.relative_to(ROOT)}（除外 {len(set(dropped))} 件）")


if __name__ == "__main__":
    main()
