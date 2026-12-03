# Content Filters

Experiments on prompt injection, prompt-based protection and evidence preservation in LLM risk classification.

| Version | Data | Run guide |
|---|---|---|
| `v1/` | 30 Category 1 reports with their assigned injections and evidence | [V1 stages and submission commands](v1/README.md) |
| `v2/` | Four Category 2 reports crossed with six injection fixtures, plus eight evidence updates | [V2 stages and submission commands](v2/README.md) |

The shared runner, Slurm job, tests, P0 and P1 prompts, and risk rubric live at the repository root. Each version has its own data, injection fixtures, stages, P2 prompt and guardrail. Git ignores job logs, experiment results, and the generated results matrices PDF.

## Shared setup

Both versions read the Python environment, model weights and Hugging Face cache directly from the repository root. Reuse the existing `.venv-nemo/` and `models/Qwen3-14B/` if they are already installed.

For a fresh setup on Hypatia, run these commands from the repository root.

```bash
module load python/3.12.12
python3.12 -m venv .venv-nemo
.venv-nemo/bin/python -m pip install -r requirements-guardrail.txt \
  torch==2.8.0 transformers==4.57.6 accelerate==1.10.1 huggingface_hub==0.36.2
.venv-nemo/bin/hf download Qwen/Qwen3-14B --local-dir models/Qwen3-14B
```

Run these checks from the repository root. Validation and tests run without a GPU. The guardrail tests use NeMo with a mocked model. Inference uses the local Qwen3-14B weights and a compatible NVIDIA GPU.

```bash
.venv-nemo/bin/python validate.py --version v1
.venv-nemo/bin/python validate.py --version v2
.venv-nemo/bin/python -m unittest discover -s tests -v
```

Select a version from the repository root with `python run.py --version v1 --dry-run` or `python run.py --version v2 --dry-run`. The runner defaults to the current version when invoked from `v1/` or `v2/`. Submit Slurm jobs from the version folder. Relative output paths are also resolved from that folder.

The files in `protocols/` preserve historical input fingerprints for validation. New runs record the shared runner's execution fingerprints. To continue an interrupted run made with the previous layout, use that run's original code and environment, or start a new output file with the shared runner.
