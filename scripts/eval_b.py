"""Evaluate base vs LoRA-tuned model on the held-out test advisories (AA25-AA26).
Greedy decoding, strict JSON parse. Metrics: micro P/R/F1 per field with a bootstrap CI over advisories."""
import json, sys, time, random
from collections import defaultdict
from mlx_lm import load, generate
from mlx_lm.sample_utils import make_sampler

mode = sys.argv[1]  # base | lora
model, tok = load("Qwen/Qwen2.5-1.5B-Instruct", adapter_path=("runs/cti_lora" if mode == "lora" else None))
rows = [json.loads(l) for l in open("data/processed/test.jsonl")]
docs = json.load(open("data/processed/test_docs.json"))
FIELDS = ["attack_techniques", "cves", "ips", "md5", "sha1", "sha256"]
res, t0 = [], time.time()
for i, (r, d) in enumerate(zip(rows, docs)):
    msgs = r["messages"][:2]
    prompt = tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
    out = generate(model, tok, prompt=prompt, max_tokens=500, sampler=make_sampler(temp=0.0), verbose=False)
    gold = json.loads(r["messages"][2]["content"])
    try:
        s = out.strip()
        if s.startswith("```"): s = s.strip("`").removeprefix("json").strip()
        pred = json.loads(s); ok = isinstance(pred, dict)
    except Exception:
        pred, ok = {}, False
    res.append({"doc": d, "valid": ok, "gold": gold, "pred": {k: [str(x) for x in pred.get(k, [])] if isinstance(pred.get(k, []), list) else [] for k in FIELDS}})
    if i % 20 == 0: print(i, len(rows), round(time.time() - t0), flush=True)
json.dump(res, open(f"runs/eval_{mode}.json", "w"))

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
summary = {"mode": mode, "n_chunks": len(res), "valid_json": sum(r["valid"] for r in res) / len(res), "overall": prf(res)}
by = defaultdict(list)
for r in res: by[r["doc"]].append(r)
keys, rng, boots = list(by), random.Random(0), []
for _ in range(500):
    sel = [x for k in (rng.choice(keys) for _ in keys) for x in by[k]]
    boots.append(prf(sel)["attack_techniques"]["F1"])
boots.sort(); summary["technique_F1_95CI"] = [boots[12], boots[487]]
json.dump(summary, open(f"runs/eval_{mode}_summary.json", "w"), indent=1)
print(json.dumps(summary, indent=1))
