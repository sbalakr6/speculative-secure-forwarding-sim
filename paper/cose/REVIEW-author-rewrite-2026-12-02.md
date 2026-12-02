# Review of the author's reworded manuscript (2 Dec 2026)

File reviewed: SSF-Computers-Security-manuscript.docx (author's reworded version)
Compared against: paper/cose/manuscript.tex and manuscript.pdf (the drafted version)

## 1. The AI declaration cannot say "no AI was used in the writing"

I compared every sentence of 8 words or more in the Word file with the drafted text, using word-level similarity.

| Section | Sentences still near-verbatim (similarity > 0.9) |
|---|---|
| Abstract | 1 of 11 (9%) |
| Introduction | 21 of 27 (77%) |
| Background and related work | 18 of 19 (94%) |
| System and threat model | 2 of 11 (18%) |
| SSF architecture | 3 of 7 (42%) |
| Formal model | 25 of 57 (43%) |
| Risk-gated speculation admission | 7 of 15 (46%) |
| Implementation and test environments | 34 of 49 (69%) |
| Evaluation | 66 of 114 (57%) |
| Discussion | 4 of 20 (20%) |
| Limitations | 6 of 13 (46%) |
| Conclusion | 2 of 6 (33%) |

Across the body, about 54% of sentences are unchanged or almost unchanged. Most of the rest are close paraphrases of drafted sentences with the same structure and order, for example "inspects every packet" changed to "inspects all packets", or "Suppose further" changed to "Further suppose".

The first draft of the text was written with Perplexity Computer. So a statement that no generative AI was used in the writing would be false, even after a full rewrite. The editor and publisher can check this, because the drafted versions are in your GitHub repository's public history.

The Computers & Security guide says AI in writing should be used "only to improve readability and language", and that use must be disclosed before the References (https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors). Use for code and analysis is outside that declaration and belongs in the methods, which Section 7.1 already does.

Honest options:

- A. State the actual use (recommended):
  "During the preparation of this work the author used Perplexity Computer (Perplexity AI) to produce an initial draft of the text from the author's outline, results and instructions, and to improve its readability and language. The author then revised and rewrote the text, reviewed and edited the content as needed, and takes full responsibility for the content of the publication."
  This is truthful. It is broader than the journal's "readability and language" use, so the editor may ask about it. Disclosing it now is far safer than having it found later.
- B. Rewrite the remaining sections from scratch in your own structure, not by swapping words, then use the journal's standard wording ("to improve the readability and language of the manuscript").
  This is only accurate if the final text really is yours. Even then, an initial AI draft is still the starting point, so A remains the cleaner choice.

## 2. Wording errors introduced in the rewrite

| Location | Your text | Problem | Suggested fix |
|---|---|---|---|
| Abstract | "until the inspection committed the market data they read" | tense | "until inspection has committed the market data they read" |
| Abstract | "compared to around 7 µs over inline Suricata" | inline is about 7 µs over plain forwarding, not "over Suricata" | "compared with about 7 µs for inline Suricata" |
| Abstract | "let benign orders out after 45 to 119 µs at median time" | awkward | "released benign orders after a median wait of 45 to 119 µs" |
| Introduction (AODPI paragraph) | "SSF inspects all packets but those on the critical path for admitted flows" | changes the meaning; it now reads as SSF skipping critical-path packets | "SSF inspects every packet, but off the critical path for admitted flows" |
| Threat model | "Flow-s that can transport these" | broken word | "Flows that can carry these" |
| Formal model, Theorem 2 | "2 (Backlog guard)" | the "Theorem" label is lost in the Word file | "Theorem 2 (Backlog guard)" |
| Theorem 2 | "all malicious flows with forwarded speculatively evidence packets" | word order | "every malicious flow whose evidence packets were forwarded speculatively" |
| Admission, Eq. (7) | "Capacity with Σ ..." | broken sentence | "Capacity: Σ x_f ρ_f ≤ R − ϵ, where ..." |
| Admission | "Sorting dominates the running time. which is re-solved each epoch" | sentence fragment | "The problem is re-solved each epoch, or whenever a flow's trust class changes." |
| Testbed rule sets | "one with all marker frames alerting (in 1-frame set)" | awkward | "in the 1-frame set every marker frame alerts" |
| Testbed counting | "un-seen orders" | hyphen | "orders that were never seen" |
| Limitations | "computed from the gate's live, timestamped events, the live gate enforced a 2 ms hold" | comma splice | "...timestamped events; the live gate itself enforced a 2 ms hold" |
| Limitations | "Three runs per configuration, one run for most 5-frame runs, supports ranges" | agreement | "Three runs per configuration (one for most 5-frame runs) support ranges, but not formal confidence intervals." |
| Limitations | "was two times different in different campaigns for unknown reasons" | awkward | "differed by a factor of two between campaigns, for reasons not yet isolated" |
| Conclusion | "added 0.55 to 0.65 µs at the median over plain forwarding (~7 µs) and inline Suricata" | wrong meaning; it says plain forwarding is about 7 µs | "added 0.55 to 0.65 µs at the median over plain forwarding, against about 7 µs for inline Suricata" |
| Conclusion | "The required in-order inspection the watermark incurs tail latency" | garbled | "The in-order inspection that the watermark needs costs tail latency" |
| Conclusion | "...commits in-order is the next step" | agreement | "...commits in order are the next steps" |

## 3. Numbers

Every number in your text matches the measured results and the drafted version. No values were changed.

## 4. Items that went backwards (the Word file is based on an older draft)

- **Affiliation:** the file says "McHenry, IL". You confirmed "Independent researcher, Chicago, IL, USA" today.
- **Competing interest:** the file has a reworded version with a [CONFIRM] note. You confirmed the exact approved text today: "The author is employed by Marex as a Vice President, Network Engineering. This research was carried out independently, was not funded by the employer, and does not describe the employer's systems. ..." Since that wording was approved, keep it exactly as it is.
- **Data availability:** the file still says "will be made available ... with an archived DOI [CONFIRM]". The current version links to https://github.com/sbalakr6/speculative-secure-forwarding-sim, which is now public.
- **Section 7.1:** the AI coding-assistant sentence still has "[CONFIRM wording.]". The sentence is accurate and should stay; only the note needs removing.

## 5. Do not submit the Word file

The Word file was converted from the PDF, and the conversion damaged:

- the equations (1)–(7);
- Table 1 (effect classes) and Table 2 (notation);
- the simulation tables, which lost their figures such as 0.997, 4,338 and 7.97;
- all the figures, which are reduced to small fragments.

Submit the PDF built from paper/cose/manuscript.tex. Your wording should be carried into that file.
