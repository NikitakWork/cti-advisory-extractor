Run 1 produced NaN loss at iter 30: 26 train chunks had prompts >= 2048 tokens, so mask_prompt left no completion tokens (0/0).
Fix: train/valid examples longer than 2048 tokens were dropped (originals kept as *.orig.jsonl). Test set unchanged. Config unchanged.
