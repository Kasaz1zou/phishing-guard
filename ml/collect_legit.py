"""正規サイトのURLを集める（学習・評価の「安全」側のデータ）

フィッシングURLは /login などのパス付きなので、正規側もトップページだけでなく
各サイトのページ内リンクを集めて、条件をそろえる。

集め方:
  1. Tranco（アクセス数ランキング）の上位サイト（.jp と全体）
  2. フィッシングでよくなりすまされる会社の公式サイト（BRAND_SITES）
  それぞれのトップページを開き、同じサイト内へのリンクを最大 LINKS_PER_SITE 件集める。

出力: data/legit/legit_urls.csv （url, domain, source）
使い方: python ml/collect_legit.py
"""
import csv, io, random, re, sys, urllib.parse, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "legit" / "legit_urls.csv"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
LINKS_PER_SITE = 15
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130 Safari/537.36"

# フィッシングでなりすまされやすい会社の公式サイト（JPCERT/CC の報告に多いブランド）
BRAND_SITES = [
    "www.smbc-card.com", "www.saisoncard.co.jp", "www.eki-net.com", "www.ana.co.jp", "www.apple.com",
    "www.amazon.co.jp", "www.jcb.co.jp", "www.americanexpress.com", "www.nhk.or.jp", "www.orico.co.jp",
    "t.pia.jp", "www.rakuten-card.co.jp", "www.uccard.co.jp", "www.visa.co.jp", "www.bk.mufg.jp",
    "www.mizuhobank.co.jp", "www.jp-bank.japanpost.jp", "www.aeon.co.jp", "www.docomo.ne.jp", "www.au.com",
    "www.softbank.jp", "paypay.ne.jp", "jp.mercari.com", "www.kuronekoyamato.co.jp", "www.sagawa-exp.co.jp",
    "www.post.japanpost.jp", "www.jal.co.jp", "eplus.jp", "www.dmm.com", "www.pairs.lv", "www.nintendo.com",
    "www.lifecard.co.jp", "www.jreast.co.jp", "www.etc-meisai.jp", "www.nta.go.jp", "www.mobilesuica.com",
    "www.yodobashi.com", "www.sbisec.co.jp", "www.rakuten-sec.co.jp", "www.nomura.co.jp", "www.monex.co.jp",
    "www.tepco.co.jp", "www.rakuten.co.jp", "www.yahoo.co.jp", "www.google.com", "www.microsoft.com",
    "www.paypal.com", "www.netflix.com", "www.line.me", "www.dcard.docomo.ne.jp", "www.cr.mufg.jp",
    "www.epos-card.co.jp", "www.ja-bank.jp", "www.resonabank.co.jp", "www.yamada-denki.jp",
]


def fetch(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "ja,en"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if "html" not in (r.headers.get("Content-Type") or ""):
            return None, r.geturl()
        return r.read(800_000).decode("utf-8", "ignore"), r.geturl()


def site_key(host):
    parts = host.split(".")
    return ".".join(parts[-3:] if len(parts) >= 3 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else parts[-2:])


def crawl(host):
    try:
        html, final = fetch(f"https://{host}/")
    except Exception:
        return []
    if not html:
        return []
    base_site = site_key(urllib.parse.urlsplit(final).hostname or host)
    urls = {final}
    for href in re.findall(r'href=["\']([^"\'#]+)', html):
        u = urllib.parse.urljoin(final, href.strip())
        p = urllib.parse.urlsplit(u)
        if p.scheme in ("http", "https") and p.hostname and site_key(p.hostname) == base_site:
            urls.add(u)
    urls = sorted(urls)
    random.Random(host).shuffle(urls)
    return [(u, base_site) for u in urls[:LINKS_PER_SITE]]


def main(n_jp=1500, n_global=1500):
    print("Tranco ランキングを取得中…")
    with urllib.request.urlopen(TRANCO_URL, timeout=120) as r:
        z = zipfile.ZipFile(io.BytesIO(r.read()))
    top = [row[1] for row in csv.reader(io.TextIOWrapper(z.open(z.namelist()[0]), "utf-8"))]
    jp = [d for d in top[:100_000] if d.endswith(".jp")][:n_jp]
    glob = [d for d in top[:20_000] if not d.endswith(".jp")]
    glob = random.Random(1).sample(glob, n_global)
    targets = [(h, "brand") for h in BRAND_SITES] + [(h, "tranco-jp") for h in jp] + [(h, "tranco") for h in glob]
    print(f"{len(targets)} サイトを巡回します…")
    rows = []
    with ThreadPoolExecutor(32) as ex:
        for (host, src), got in zip(targets, ex.map(lambda t: crawl(t[0]), targets)):
            rows += [(u, d, src) for u, d in got]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "domain", "source"])
        w.writerows(rows)
    print(f"{len(rows)} 件 / {len({r[1] for r in rows})} サイト → {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main(*map(int, sys.argv[1:3]))
