# JNCA manuscript draft

Elsevier `elsarticle` (preprint, author-year, `elsarticle-harv`). Build with `latexmk -pdf manuscript.tex`.

- `manuscript.tex`, `references.bib`: manuscript (abstract 247 words, 7 keywords)
- `highlights.docx` / `highlights.txt`: 5 highlights, each at most 85 characters
- `cover-letter.docx`: cover letter draft
- `figures/`: all drawn with matplotlib code. `ssf_flow.png` and `eval_pipeline.png` come from
  `SSF_FIG_DIR=$PWD/paper/jnca/figures SSF_NO_TITLE=1 python3 experiments/make_diagrams.py` (run inside `experiments/`),
  `testbed_results.png` from `experiments/make_testbed_fig.py`, `real_md_p99_vs_gbps.png` from `experiments/make_real.py`.

Sections 8 (simulation, modeled attacks and inspection on real packet timing) and 9 (two-server testbed
measurements) are reported separately. Placeholders marked [CONFIRM] must be resolved before submission.
