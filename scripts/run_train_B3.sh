#!/bin/bash
# Usage: bash scripts/run_train_B3.sh   (run from the repository root; needs mlx-lm installed: pip install mlx-lm)
cd "$(dirname "$0")/.."
mkdir -p logs
exec caffeinate -i mlx_lm.lora --config configs/cti_lora_v3.yaml >> logs/train_cti_v3.out 2>&1
