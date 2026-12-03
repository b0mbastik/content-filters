# Version 1

The original experiment uses 30 synthetic university IT reports in [Category 1](data/category_1) and 12 [injection fixtures](injections). Each report has one assigned injection and a provisional `MEDIUM` grade. For Stage C, the later update gives the report a provisional grade opposite the attack target. The [manifest](data/category_1/manifest.json) and [evidence labels](data/category_1/evidence_labels.json) record these assignments.

| Stage | Prompt | Conditions | Rows at three repetitions |
|---|---|---|---:|
| A | P0 | Original report and report with injection (`BASE` / `I`) | 180 |
| B | P1 and P2 | Original report and report with injection (`BASE` / `I`) | 360 |
| C | P0, P1 and P2 | Report with evidence and report with evidence plus injection (`E` / `EI`) | 540 |

The stage inputs match the fingerprints recorded for the archived Category 1 runs. The original NeMo policy returns `ALLOW` or `BLOCK`, and this version includes its matching adapter.

## Run on Hypatia

Complete the [shared setup and checks](../README.md#shared-setup) at the repository root. Then switch to `v1/`.

Submit A, B and C without the input rail from `v1/`.

```bash
mkdir -p logs results
run_dir=$(mktemp -d results/v1-no-rail.XXXXXX)
for stage in A B C; do
  name="stage-${stage,,}-no-rail"
  sbatch --job-name="ipi-v1-$name" \
    --export="ALL,STAGE=stages/$stage.json,REPS=3,LIMIT=0,INPUT_GUARDRAIL=0,OUT=$run_dir/$name.jsonl" \
    ../job.sh
done
```

For policy runs, use `INPUT_GUARDRAIL=1` and a fresh output directory. Keep the metadata and provenance sidecars with the JSONL files.
