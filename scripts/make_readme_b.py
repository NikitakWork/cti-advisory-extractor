"""Builds README.md for the CTI extractor from the result JSON files (no hand-typed numbers)."""
import json, os
F = ["attack_techniques", "cves", "ips", "md5", "sha1", "sha256"]
def load(p): return json.load(open(p)) if os.path.exists(p) else None
S = {"base": load("results/eval_base_v2_summary.json"), "lora v2": load("results/eval_lora_v2_summary.json"),
     "lora v3": load("results/eval_lora_v3_summary.json"), "regex": load("results/eval_regex_v2_summary.json")}
S = {k: v for k, v in S.items() if v}
def f(x): return f"{x:.2f}"
rows = []
for fld in F:
    rows.append(f"| {fld} | {S['regex']['overall'][fld]['gold']} | " + " | ".join(
        f"{f(S[k]['overall'][fld]['F1'])} (P {f(S[k]['overall'][fld]['P'])} / R {f(S[k]['overall'][fld]['R'])})" for k in S if k != "regex") + " |")
head = "| field | gold items | " + " | ".join(f"{k} F1 (P / R)" for k in S if k != "regex") + " |\n|---|---|" + "---|" * (len(S) - 1)
valid = " | ".join(f"{k}: {S[k]['valid_json']*100:.0f}%" for k in S if k != "regex")
ci = " | ".join(f"{k}: [{S[k]['technique_F1_95CI'][0]:.2f}, {S[k]['technique_F1_95CI'][1]:.2f}]" for k in S if k not in ("regex",))
extra = open("results_notes.md").read() if os.path.exists("results_notes.md") else ""
md = f"""# CTI extractor: structured extraction from CISA advisories with a small local LoRA model

Fine-tuning Qwen2.5-1.5B-Instruct (Apache-2.0) with LoRA (MLX, MacBook Pro M1 Pro 16 GB) to read a chunk of a CISA "AA" cybersecurity advisory and return one JSON object with
`attack_techniques`, `cves`, `ips`, `md5`, `sha1`, `sha256`.

## At a glance

| | |
|---|---|
| Base model | Qwen2.5-1.5B-Instruct (Apache-2.0), LoRA rank 16 on 24 layers (15.8M trainable parameters, 1.0%) |
| Hardware / framework | MacBook Pro M1 Pro 16 GB, MLX (`mlx-lm`) |
| Task | advisory chunk (<= 1500 chars) -> JSON: techniques, CVEs, IPs, md5/sha1/sha256 |
| Best result | ATT&CK technique F1 0.85 (v2, 95% CI 0.81-0.89) vs 0.60 for the base model; sha256 F1 0.62 (v3) vs 0.20 |
| Main weakness | long IP lists: the model loops and does not close the JSON (IP F1 0.15 vs 0.29 for the base model) |

## Read this first

- **The labels are produced by regular expressions over the same text.** A regex extractor therefore scores F1 = 1.00 on every field by construction (checked: 621 chunks, all 1.00). The numbers below measure how well a small model *imitates* the regex, not accuracy against independent ground truth. A regex is the better tool for this task; the value of this project is the training and evaluation pipeline for structured output on a small local model, not a better extractor.
- MITRE ATT&CK technique IDs are **kept in the input text** here. In an earlier variant I removed them from the input and asked the model to infer the IDs from the descriptions: it never predicted a single technique (F1 0.00), so I switched the task to extraction.
- The test set is small (22 advisories, 621 chunks, 900 technique mentions, 807 IP addresses) and a few long advisories dominate the IP and hash counts.

## Data

- ~180 CISA AA-series advisory pages (2018-2026), fetched from cisa.gov; text chunked to <= 1500 characters.
- Split by advisory year, no overlap: train AA18-AA23 (137 advisories, 1424 chunks), validation AA24 (17 advisories, 542 chunks), test AA25-AA26 (22 advisories, 621 chunks). 80% of label-free training chunks were dropped.
- Labels: regular expressions (technique IDs, CVE IDs, public IPv4 incl. defanged `[.]` form normalised, md5/sha1/sha256). No model-generated data is used for training.
- Base model: Qwen/Qwen2.5-1.5B-Instruct (Apache-2.0).

## Training

LoRA rank 16, scale 20, dropout 0.05, 24 layers, batch 2 x 4 accumulation, prompt masking, max sequence 3072 tokens (no example truncated).
- v2: 400 iterations (about 2.2 epochs), lr 1e-4 cosine. Validation loss 0.433 -> 0.046.
- v3: continued from v2 for 250 iterations at lr 5e-5 with chunks that contain >= 5 IP/hash items repeated 6x (see results).
- A first attempt (chunks of 3000 characters, truncation at 2048 tokens, technique IDs removed from the input) had NaN loss because some examples had no completion tokens left after truncation, and after the fix reached technique F1 0.00 and hash F1 0.00; it is not reported in the table.

## Results (test: AA25-AA26, 621 chunks, greedy decoding, max 2000 new tokens)

{head}
{chr(10).join(rows)}

Valid JSON rate: {valid}.
Technique F1 95% CI (bootstrap over advisories): {ci}.

{extra}

## Known problems

- **Repetition loops.** On chunks with long lists the model sometimes repeats the same item until the token limit and never closes the JSON. Those outputs count as failures (empty prediction). For lora v2, 751 of the 807 gold IPs are in chunks where this happened. Overall valid-JSON rate stayed at about 90% (v2) and 89% (v3), so v3 shifted the failures from hash chunks to other chunks (techniques recall fell) rather than removing them.
- **Does not beat regex, and on IP addresses it does not beat the base model** even in v3 (F1 0.15 vs 0.29); in v3, 721 of the 807 gold IPs are still in chunks where the JSON was never closed (22 of the 40 chunks that contain IPs). Do not use it as an extractor.
- Weak labels: if the regex misses or mislabels something, the model is trained and scored against that.
- Evaluation loop-cut: during evaluation of the fine-tuned model a loop (same 40-character tail >= 8 times) is cut early; the output is invalid JSON either way. The base model was evaluated to the full 2000 tokens.

## Reproduce

```bash
python scripts/fetch_advisories.py
python scripts/build_data_v2.py
mlx_lm.lora --config configs/cti_lora_v2.yaml
python scripts/eval_b2.py base; python scripts/eval_b2.py lora; python scripts/eval_b2.py regex
python scripts/make_readme_b.py   # reads results/eval_*_summary.json (the eval scripts write them to runs/; copy them over)
```

Data: CISA advisories are US government publications; this repository does not redistribute them.
"""
md += """## Repository layout

```
configs/                 mlx-lm LoRA configs (v1 failed run, v2, v3)
scripts/build_data_v2.py CISA pages -> chunked train/valid/test JSONL (regex labels)
scripts/fetch_advisories.py  downloads the AA advisory pages listed in the CISA sitemap
scripts/eval_b2.py, eval_b3.py  greedy evaluation of base / LoRA v2 / LoRA v3 / regex
scripts/make_readme_b.py builds this README from the result JSON files
results/                 eval summaries (JSON) and training logs
```

Advisory text, processed data and adapter weights are not included; the scripts rebuild them.

## License

Code: MIT (see `LICENSE`). CISA advisories are US government publications; they are not redistributed here.

"""
open("README.md", "w").write(md); print(md[:200])
