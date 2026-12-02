# Editable Word version of the manuscript

Builds SSF-CompSec-manuscript-editable.docx from ../manuscript.tex (run latexmk first so manuscript.aux exists).

    mkdir -p /tmp/dx && cd /tmp/dx
    for f in <repo>/paper/cose/figures/*.pdf; do pdftoppm -png -r 250 -singlefile $f $(basename $f .pdf); done
    cp <repo>/paper/cose/references.bib <repo>/paper/cose/tools/{refs.lua,meta.yaml,elsevier-harvard.csl} .
    python3 <repo>/paper/cose/tools/prep.py
    pandoc pre.tex -f latex -t docx --lua-filter refs.lua --citeproc --bibliography references.bib \
      --csl elsevier-harvard.csl --metadata-file meta.yaml --number-sections -o draft.docx

Then set Letter page size, full-width tables and 6.4 in figures (python-docx). The LaTeX source stays the master for submission.
