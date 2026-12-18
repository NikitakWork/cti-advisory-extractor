"""Evaluate base vs LoRA-tuned model on the held-out test advisories (AA25-AA26).
Greedy decoding, strict JSON parse. Metrics: micro P/R/F1 per field with a bootstrap CI over advisories."""
import json, sys, time, random
from collections import defaultdict
from mlx_lm import load, generate, stream_generate
from mlx_lm.sample_utils import make_sampler

mode = sys.argv[1]  # base | lora | regex
TAG = "v2"
import re
sys.path.insert(0, "scripts")
model = tok = None
if mode != "regex":
    model, tok = load("Qwen/Qwen2.5-1.5B-Instruct", adapter_path=("runs/cti_lora_v2" if mode == "lora" else None))
rows = [json.loads(l) for l in open("data/processed_v2/test.jsonl")]
docs = json.load(open("data/processed_v2/test_docs.json"))
FIELDS = ["attack_techniques", "cves", "ips", "md5", "sha1", "sha256"]
res, t0 = [], time.time()
if mode == "regex":
    src = open("scripts/build_data_v2.py").read()
    ns = {}
    exec(src.split("def scrub")[0].split("def page_text")[0].replace("from bs4 import BeautifulSoup","") + src[src.index("def private"):src.index("def scrub")], ns)
    LABEL = ns["label"]
n_trunc = 0
for i, (r, d) in enumerate(zip(rows, docs)):
    msgs = r["messages"][:2]
    if mode == "regex":
        out = json.dumps(LABEL(r["messages"][1]["content"]))
    else:
        prompt = tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
        # greedy decoding, same 2000-token cap; a degenerate loop (same 40-char tail >= 8 times) is cut early to save time.
        # such outputs are not valid JSON either way, so they count as failures exactly as if they ran to the cap.
        out, k = "", 0
        for resp in stream_generate(model, tok, prompt=prompt, max_tokens=2000, sampler=make_sampler(temp=0.0)):
            out += resp.text; k += 1
            if k % 50 == 0 and len(out) > 400 and out.count(out[-40:]) >= 8:
                n_loop = globals().get("n_loop", 0) + 1; globals()["n_loop"] = n_loop; break
    gold = json.loads(r["messages"][2]["content"])
    try:
        s = out.strip()
        if s.startswith("```"): s = s.strip("`").removeprefix("json").strip()
        pred = json.loads(s); ok = isinstance(pred, dict)
    except Exception:
        pred, ok = {}, False
    res.append({"doc": d, "valid": ok, "gold": gold, "pred": {k: [str(x) for x in pred.get(k, [])] if isinstance(pred.get(k, []), list) else [] for k in FIELDS}})
    if i % 20 == 0: print(i, len(rows), round(time.time() - t0), flush=True)
json.dump(res, open(f"runs/eval_{mode}_{TAG}.json", "w"))

def prf(sel):
    out = {}
    for f in FIELDS:
        tp = fp = fn = 0
        for r in sel:
            g, p = set(r["gold"][f]), set(r["pred"][f])
            tp += len(g & p); fp += len(p - g); fn += len(g - p)
        P = tp / (tp + fp) if tp + fp else 0.0; R = tp / (tp + fn) if tp + fn else 0.0
        out[f] = {"P": P, "R": R, "F1": 2 * P * R / (P + R) if P + R else 0.0, "gold": tp + fn}
    return out
summary = {"mode": mode, "tag": TAG, "n_chunks": len(res), "loop_cut": globals().get("n_loop", 0), "valid_json": sum(r["valid"] for r in res) / len(res), "overall": prf(res)}
by = defaultdict(list)
for r in res: by[r["doc"]].append(r)
keys, rng, boots = list(by), random.Random(0), []
for _ in range(500):
    sel = [x for k in (rng.choice(keys) for _ in keys) for x in by[k]]
    boots.append(prf(sel)["attack_techniques"]["F1"])
boots.sort(); summary["technique_F1_95CI"] = [boots[12], boots[487]]
json.dump(summary, open(f"runs/eval_{mode}_{TAG}_summary.json", "w"), indent=1)
print(json.dumps(summary, indent=1))
