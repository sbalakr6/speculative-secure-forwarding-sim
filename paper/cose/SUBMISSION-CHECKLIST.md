# Computers & Security submission checklist: SSF manuscript

Journal: Computers & Security (Elsevier, ISSN 0167-4048). Article type: Full Length Article. Submission system: Editorial Manager, reached from "Submit your article" on the journal home page. Requirements below are from the [Guide for Authors](https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors), checked 2 Dec 2026 and rechecked 3 Dec 2026 against the ported manuscript (author's 3 Dec rewrite).

## Submitted

Submitted to Computers & Security on 3 Dec 2026 at 18:04 CST through the new Editorial Manager portal, as a Full Length Article, subscription route, with the SSRN preprint question answered by the author. Manuscript number: [pending confirmation e-mail]. The portal had no reviewer-suggestion step, so suggested reviewers were listed in the cover letter. To do: sign in from the confirmation e-mail, and update the account address from Chicago to 264 Pembrook Ln, Mundelein, IL 60060.

## Where the manuscript stands (3 Dec 2026)

| Requirement (Guide for Authors) | Status | Result |
|---|---|---|
| Scope: computer and network security; cryptology and digital watermarking excluded | Intrusion prevention and DPI for trading networks; Section 5.4 and the cover letter say "watermark" is a sequence-number marker | Pass |
| Usual length 5,000-10,000 words (the guide does not say whether tables count) | 7,808 words of prose from Introduction to Conclusion; 11,392 if the eight tables and captions are counted; 578 words of references | Pass on prose. "Usual size" is guidance, not a hard limit |
| Abstract stands alone, no citations, uncommon abbreviations defined | 265 words, no citations; "p99" replaced with "99th-percentile" | Pass (no word limit stated) |
| 5-10 keywords, no plurals, no "and"/"of" | 8 keywords | Pass |
| Highlights: separate editable file named "Highlights", 3-5 bullets, max 85 characters | `SSF-Highlights.docx`, 5 bullets, 79-84 characters; "inline IDS" corrected to "inline IPS" (Suricata ran in IPS mode) | Pass |
| Title page: names, affiliation where the work was done, corresponding author, e-mail | Independent researcher, 264 Pembrook Ln, Mundelein, IL 60060, USA; e-mail and ORCID in the footnote | Pass |
| Figures: vector PDF/EPS with embedded fonts, captions below, placed near the text | Four vector PDFs, all fonts embedded | Pass |
| References: any consistent style at first submission | Author-year, DOIs; every cited key is in the .bib and every .bib entry is cited; no undefined references in the build | Pass |
| Single anonymized review | Author name on the title page | Pass |
| Biographical sketch, 50-100 words | Was 102 words after the rewrite; now 99 ("pioneering", "A researcher") | Pass |
| CRediT statement | Present | Pass |
| Declaration of competing interest | Approved text in the manuscript | Pass in the manuscript. Still to do: generate the .docx with Elsevier's declarations tool and upload it at "Attach Files" |
| Data statement | Links to https://github.com/sbalakr6/speculative-secure-forwarding-sim (public) | Pass |
| Generative AI declaration, own section before the References, template sentence | Present before the References, author's wording (3 Dec): Perplexity Computer for the initial draft and for readability and language | Present. Note: the policy allows AI in writing only for readability and language, so the editor may ask about the drafting disclosure |
| AI use in research tools (code, figures) | Section 7.1 | Pass |
| Cover letter | Final, dated 03-Dec-2026; numbers and claims match; notes that suggested reviewers are in the submission system | Pass. Change the date if you submit on a later day |
| Suggested reviewers: several, institutional e-mails, no collaborators in 3 years, not editorial board, diverse regions | Four prepared (kept private, not in this repository); none on the editorial board | Ready: confirm no conflicts, then enter in Editorial Manager |
| Publishing option | Subscription, no fee (open access would be USD 3,310) | Choose subscription in Editorial Manager |

## Must resolve before you press Submit

1. **AI declaration:** author's wording applied 3 Dec. It discloses the initial draft; Grammarly is no longer named. The repository code is disclosed in Section 7.1.
2. **Generate the competing-interest .docx** with Elsevier's declarations tool, using the text below, and upload it unconverted.
3. **Suggested reviewers:** entries ready (kept outside the public repository). Confirm no conflicts, then enter them in Editorial Manager. Do not e-mail the reviewers.
4. **Repository history:** done 3 Dec. All commits rewritten; lab management and link addresses replaced with RFC 5737 documentation addresses and the lab login replaced with `labuser`. Commit hashes changed.
5. **Not under review elsewhere:** keep it that way while the manuscript is with Computers & Security.

Done since 2 Dec: text rewritten in the author's own words (6% near-verbatim) and ported to LaTeX; repository made public; all [CONFIRM] placeholders resolved.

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
