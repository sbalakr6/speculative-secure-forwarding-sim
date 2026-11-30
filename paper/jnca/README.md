# JNCA manuscript draft

Elsevier `elsarticle` (preprint, author-year, `elsarticle-harv`). Build with `latexmk -pdf manuscript.tex`.

- `manuscript.tex`, `references.bib`: manuscript (abstract 248 words, 7 keywords)
- `highlights.docx` / `highlights.txt`: 5 highlights, each at most 85 characters
- `cover-letter.docx`: cover letter draft
- `figures/`: all drawn with matplotlib code. `ssf_flow.png` and `eval_pipeline.png` come from
  `SSF_FIG_DIR=$PWD/paper/jnca/figures SSF_NO_TITLE=1 python3 experiments/make_diagrams.py` (run inside `experiments/`),
  `testbed_campaign.png` from `experiments/make_campaign_fig.py` (after `experiments/collect_twohost.py`;
  `testbed_results.png` from `experiments/make_testbed_fig.py` is the earlier multi-queue matrix and is no longer used), `real_md_p99_vs_gbps.png` from `experiments/make_real.py`.

Section 8 (Evaluation) reports the simulation (modeled attacks and inspection on real packet timing) and the
two-server testbed (real software and hardware timestamps, synthetic attack frames) in turn, then compares them
in Table 8. Placeholders marked [CONFIRM] must be resolved before submission.
