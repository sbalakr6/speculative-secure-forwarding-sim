# Computers & Security submission checklist: SSF manuscript

Journal: Computers & Security (Elsevier, ISSN 0167-4048). Article type: Full Length Article. Submission system: Editorial Manager, reached from "Submit your article" on the journal home page. Requirements below are from the [Guide for Authors](https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors), checked 2 Dec 2026.

## Where the manuscript stands

| Requirement (Guide for Authors) | Status in `paper/cose/` |
|---|---|
| Scope: computer and network security, practical value to practitioners; cryptology (incl. digital watermarking) excluded | Fits: intrusion prevention and DPI for trading networks. "Watermark" here means a sequence-number progress marker; Section 5.4 and the cover letter say so explicitly |
| Usual length 5,000-10,000 words | About 9,960 words from Introduction to the end of the Conclusion (tables and captions included), plus 579 words of references |
| Abstract, stands alone, no citations | 249 words, no citations |
| 5-10 keywords, no plurals, no "and"/"of" terms | 8 keywords |
| Highlights: separate editable file, "Highlights" in the file name, 3-5 bullets, max 85 characters each | `SSF-Highlights.docx`, 5 bullets, 79-84 characters |
| Graphical abstract | Optional; not prepared |
| References: any consistent style at first submission | Author-year (elsarticle-harv), DOIs included |
| Figures: vector PDF/EPS, or TIFF/JPG of at least 300 dpi | All four figures are now vector PDFs drawn from the same code as the PNGs |
| Single anonymized review | Author name stays on the title page |
| Biographical sketch, 50-100 words | Added at the end; the author's text, exactly 100 words (at the limit, so any addition needs a matching cut) |
| CRediT statement | Present |
| Declaration of competing interest | Confirmed and approved; text in manuscript. Must also be generated with Elsevier's declarations tool (.docx) and uploaded at "Attach Files" |
| Data statement | Points to https://github.com/sbalakr6/speculative-secure-forwarding-sim; the repository must be public before submission |
| Generative AI declaration before the References, in the prescribed wording | Present; discloses Perplexity Computer for the initial draft and Grammarly for language (3 Dec) |
| Suggested reviewers: several names with institutional e-mails, no collaborators in the last 3 years, not editorial board, diverse regions | Not in the cover letter; enter them in Editorial Manager |
| Publishing option | Subscription: no publication fee. Open access would cost USD 3,310 ([open access options](https://www.sciencedirect.com/journal/computers-and-security/publish/open-access-options)). Choose subscription in Editorial Manager |

## Must resolve before you press Submit

1. **Rewrite the text in your own words.** The journal allows generative AI in writing only to improve readability and language. The draft was written with AI help, so the declaration in the manuscript is true only after you rewrite it. AI help with the code and figures is described in Section 7.1, which is where the policy expects research-tool use to be stated.
2. **Make the repository public** (the data statement links to it), after replacing the lab addresses and server setup notes.
3. **[CONFIRM] placeholders:** none left in the manuscript. The prose is the author's 3 Dec rewrite; the author should read the final AI declaration once more before submitting. The cover letter is final (dated 02-Dec-2026) and the competing-interest statement is confirmed. Affiliation is set to Independent researcher, Chicago, IL, USA; correspondence e-mail 123suresh@gmail.com.
4. **Suggested reviewers:** several, with institutional e-mail addresses, entered in Editorial Manager.
5. **Not under review elsewhere:** the manuscript was never submitted to JNCA; keep it that way while it is with Computers & Security.

## Files to upload in Editorial Manager

| Item | File |
|---|---|
| Manuscript (PDF for review; LaTeX source can be added now and is required at revision) | `manuscript.pdf`, plus `manuscript.tex`, `references.bib`, `figures/*.pdf` |
| Highlights | `SSF-Highlights.docx` |
| Cover letter | `SSF-CoverLetter-CompSec.docx` |
| Declaration of competing interest | .docx from Elsevier's declarations tool (do not convert it to PDF) |
| Figures | `figures/ssf_flow.pdf`, `eval_pipeline.pdf`, `real_md_p99_vs_gbps.pdf`, `testbed_campaign.pdf` |

## Declaration-tool text (competing interest)

"The author is employed by Marex as a Vice President, Network Engineering. This research was carried out independently, was not funded by the employer, and does not describe the employer's systems. The author declares no other known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper."

Build: `latexmk -pdf manuscript.tex` in `paper/cose/`.
