"""Build the CTI extraction dataset (idea B) from CISA AA-series advisories.

Task: given a chunk of an advisory (v2: IDs kept in the text, chunks of 1500 chars), output JSON with
  attack_techniques (IDs that the chunk's authors listed next to the described behaviour), cves, ips, md5, sha1, sha256.
Labels are weak labels taken from the chunk text itself (explicit IDs / regex), no model-generated data.
Split by advisory year: train AA18-AA23, val AA24, test AA25-AA26.
"""
import glob, json, os, random, re
from bs4 import BeautifulSoup

SYSTEM = ("You extract threat-intelligence data from a chunk of a security advisory. "
          "Reply with one JSON object with keys attack_techniques, cves, ips, md5, sha1, sha256. "
          "attack_techniques: MITRE ATT&CK technique IDs (like T1566 or T1059.001) for the behaviour described in the chunk. "
          "Use empty lists when nothing applies.")
TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\[?\.\]?)){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
H = {"md5": re.compile(r"\b[a-fA-F0-9]{32}\b"), "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"), "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b")}
MAXC = 1500

def page_text(path):
    s = BeautifulSoup(open(path, encoding="utf-8", errors="replace").read(), "lxml")
    for t in s(["script", "style", "nav", "header", "footer", "form"]): t.decompose()
    body = s.select_one(".c-article") or s.select_one("main") or s
    lines = [l.strip() for l in body.get_text("\n", strip=True).split("\n")]
    return [l for l in lines if l]

def chunks(lines):
    cur, n = [], 0
    for l in lines:
        if n + len(l) > MAXC and cur:
            yield "\n".join(cur); cur, n = [], 0
        cur.append(l[:MAXC]); n += len(l) + 1
    if cur: yield "\n".join(cur)

def private(ip):
    a = [int(x) for x in ip.split(".")]
    return a[0] in (10, 127, 0) or (a[0] == 192 and a[1] == 168) or (a[0] == 172 and 16 <= a[1] <= 31)

def label(raw):
    techs = sorted(set(TECH.findall(raw)))
    cves = sorted({c.upper() for c in CVE.findall(raw)})
    ips = sorted({m.replace("[", "").replace("]", "") for m in IPV4.findall(raw)} - set())
    ips = [i for i in ips if not private(i)]
    hs = {k: sorted({h.lower() for h in r.findall(raw)}) for k, r in H.items()}
    # a 64-hex string contains no standalone 32/40-hex word, so the three are disjoint thanks to \b
    return {"attack_techniques": techs, "cves": cves, "ips": ips, **hs}

def scrub(raw):
    t = TECH.sub("", raw)
    t = re.sub(r"\[\s*\]|\(\s*\)|\(\s*,\s*\)|\s+,", lambda m: "", t)
    return re.sub(r"[ \t]{2,}", " ", t)

rng = random.Random(7)
out = {"train": [], "valid": [], "test": []}
stats = {k: {"docs": set(), "chunks": 0, "tech": 0, "cve": 0, "ip": 0, "hash": 0, "empty": 0} for k in out}
for p in sorted(glob.glob("data/raw/pages/*.html")):
    aid = os.path.basename(p)[:-5]; yr = int(aid[2:4])
    split = "train" if yr <= 23 else "valid" if yr == 24 else "test"
    for ch in chunks(page_text(p)):
        lab = label(ch); empty = not any(lab.values())
        if split == "train" and empty and rng.random() > 0.2: continue  # keep 20% of label-free chunks for training
        if len(ch) < 200: continue
        ex = {"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": ch},
                           {"role": "assistant", "content": json.dumps(lab, ensure_ascii=False)}], "doc": aid}
        out[split].append(ex)
        s = stats[split]; s["docs"].add(aid); s["chunks"] += 1; s["empty"] += empty
        s["tech"] += len(lab["attack_techniques"]); s["cve"] += len(lab["cves"]); s["ip"] += len(lab["ips"])
        s["hash"] += sum(len(lab[k]) for k in H)

os.makedirs("data/processed_v2", exist_ok=True)
for k, v in out.items():
    with open(f"data/processed_v2/{k}.jsonl", "w") as f:
        for ex in v: f.write(json.dumps({"messages": ex["messages"]}, ensure_ascii=False) + "\n")
    json.dump([e["doc"] for e in v], open(f"data/processed_v2/{k}_docs.json", "w"))
for k, s in stats.items():
    print(k, {a: (len(b) if isinstance(b, set) else b) for a, b in s.items()})
