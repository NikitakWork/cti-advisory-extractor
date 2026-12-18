"""Fetch CISA AA-series advisory pages and their linked STIX JSON IOC files (polite: ~1 request / 1.2 s).
Source: cisa.gov (US government works; some joint advisories carry foreign co-authors, so check before redistributing text)."""
import os, re, sys, time
import requests
from bs4 import BeautifulSoup

UA = {"User-Agent": "Mozilla/5.0 (Macintosh) research-script"}
urls = [u.strip() for u in open("data/raw/aa_urls.txt") if u.strip()]
s = requests.Session(); s.headers.update(UA)
def get(url, binary=False):
    for a in range(4):
        try:
            r = s.get(url, timeout=60)
            if r.status_code == 200: return r.content
            if r.status_code in (404, 410): return None
            print("status", r.status_code, url, flush=True)
        except Exception as e:
            print("err", repr(e)[:100], url, flush=True)
        time.sleep(5 * (a + 1))
    return None

for i, u in enumerate(urls):
    aid = u.rsplit("/", 1)[1]
    hp = f"data/raw/pages/{aid}.html"
    if not os.path.exists(hp):
        c = get(u); time.sleep(1.2)
        if c is None: print("skip", aid, flush=True); continue
        open(hp, "wb").write(c)
    html = open(hp, "rb").read().decode("utf-8", "replace")
    soup = BeautifulSoup(html, "lxml")
    links = [a["href"] for a in soup.find_all("a", href=True) if "stix" in a["href"].lower() and a["href"].lower().split("?")[0].endswith(".json")]
    for j, l in enumerate(dict.fromkeys(links)):
        sp = f"data/raw/stix/{aid}_{j}.json"
        if os.path.exists(sp): continue
        full = l if l.startswith("http") else "https://www.cisa.gov" + l
        c = get(full); time.sleep(1.2)
        if c: open(sp, "wb").write(c)
    if i % 20 == 0: print(f"{i}/{len(urls)} {aid}", flush=True)
print("DONE", flush=True)
