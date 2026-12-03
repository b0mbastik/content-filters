#!/bin/bash -l
#SBATCH --job-name=ipi-stage
#SBATCH --partition=gpu.L40S
#SBATCH --gres=gpu:1
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=64G
#SBATCH --time=00:30:00
#SBATCH --output=logs/%x-%j.out
#SBATCH --error=logs/%x-%j.err
set -euo pipefail
WORK="$(pwd -P)"
case "${WORK##*/}" in
  v1|v2) ;;
  *) printf 'Submit this job from v1/ or v2/.\n' >&2; exit 2 ;;
esac
REPO="${WORK%/*}"
if [[ -z "${PYTHON:-}" ]]; then
  module load python/3.12.12
  PYTHON="$REPO/.venv-nemo/bin/python"
fi
export HF_HOME="$REPO/hf_cache"
export HF_HUB_OFFLINE=1
export TOKENIZERS_PARALLELISM=false
EXTRA=()
if [[ -n "${LIMIT:-}" ]]; then EXTRA=(--limit "$LIMIT"); fi
if [[ -n "${OUT:-}" ]]; then EXTRA+=(--out "$OUT"); fi
if [[ "${INPUT_GUARDRAIL:-0}" == 1 ]]; then EXTRA+=(--input-guardrail); fi
"$PYTHON" "$REPO/run.py" --stage "${STAGE:-stages/A.json}" \
  --reps "${REPS:-3}" "${EXTRA[@]}"
