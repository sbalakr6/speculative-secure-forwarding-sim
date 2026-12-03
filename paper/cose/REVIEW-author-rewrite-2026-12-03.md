# Review of SSF-manuscript_rewritten.docx (3 Dec 2026)

Compared sentence by sentence with the text-only draft (SSF-CompSec-text-only.docx) and the LaTeX source.

## Summary

- The text is now largely in your own wording. Only 24 of 383 sentences (6%) are still near-verbatim, down from about 54% in the 2 Dec version.
- The section structure and almost every number match the measured results.
- One factual error must be fixed: "each violating Theorem 999" in Section 8.1.8.
- Two meaning reversals must be fixed, both in the Conclusion.
- All the formal statements are missing; only their proofs remain.
- About a dozen places have text pasted twice or cut off.
- The AI declaration and the end-matter statements need correcting.

## 1. Must fix: errors in content

| Where | Your text | Problem | Fix |
|---|---|---|---|
| 8.1.8 Full 600 s replay | "again with each violating Theorem 999" | says every episode violated a theorem; the opposite of the result | "again with no Theorem 1 violation (maximum ratio 0.999)" |
| 8.1.8 | "Combined with the main runs, which yielded 82,609 episodes" | 82,609 is the combined total, not the main runs (11,338) | "Together with the main runs, 82,609 episodes produced no violation" |
| 11 Conclusion | "inspects every packet on the critical path" | reverses the central idea | "inspects every packet off the critical path" |
| 11 Conclusion | "(21 to 28% in simulation, 4 to 49% on orders)" | number and wording garbled | "(21 to 28% in simulation, 34 to 49% on hardware)" |
| 8.2 opening | "they utilize synthetic attack framework data, path, and watermark gate decisions" | garbled | "they use synthetic attack frames, a software data path, and watermark-gate decisions evaluated on live event times" |
| 10 Limitations | "has not yet been implemented" | the gate was implemented; the watermark rule was not run on the wire | "has not been run" |
| 1 Introduction | "Flows are forwarded immediately" | drops "admitted"; it now reads as if all flows are forwarded | "Admitted flows are forwarded immediately" |
| Abstract | "rejects any flow subsequently identified as malicious" | SSF contains flows; it does not reject them | "contains any flow subsequently identified as malicious" |
| 1 Introduction | "may reach the venue as legitimate exposure" | changes the meaning | "reach the venue as real financial exposure" |

## 2. Must fix: missing formal statements

Your file keeps the proofs but drops the statements they prove:

- Definition 1 (Exposure window) and Equation (1). The sentence "The exposure window is therefore composed of the following elements:" now ends with nothing.
- Definition 2 (Harm). The sentence "The harm bound then follows from" is cut off.
- Theorem 1 (Bounded exposure window) with Equation (2).
- Theorem 2 (Backlog guard) with Equation (3), and the end of its proof.
- Corollary 1.
- The Gate rule (Equation (4)) and Theorem 3 (No unverified egress).
- Proposition 1 (When the gate is free).
- Equations (5)–(7), the capacity constraint ("The capacity constraint requires..." is cut off), and Proposition 2.

When the text goes back into LaTeX, the original statements and equations will be kept. Tell me if you want to reword them yourself.

## 3. Pasted twice or cut off

| Where | Text |
|---|---|
| 1 Introduction, paragraph 2 | "Operators who are tasked with protecting these pOperators responsible for..." |
| 1 Introduction, paragraph 3 | "...may bypass the inline path.me way that processor architects look..." (the start of "This paper treats the problem the same way..." is lost) |
| 1 Introduction, roadmap | "Section 4: Architecture. Section 5: ..." drops Sections 2 and 3 and reads as notes; write it as sentences |
| 4 Architecture | "ClassifFigure 1 illustrates ... (Section 6)." The Classifier component description is lost and the intro sentence is repeated |
| 5.3 | "IIn the simulator..." |
| 5.3 / 5.4 | "...that triggers the guard.5.4. Commit-gated egress" (heading run into the paragraph) |
| 5.4 | "cj(t) is non-This rule is intentionally conservative" ("non-decreasing" is cut off and the gate rule is lost) |
| 7.1 | "single-threaded discrete-evenThe simulator is a single-threaded..." |
| 8.2 | "8.2. Table 6 and Figure 4(a)..." (the headings "8.2 Hardware testbed" and "8.2.1 Forwarding latency" are lost) |
| 8.2.2 | "8.2.2. Detection. With the 1-frame..." (heading merged into the paragraph) |
| 2 Related work | "malicious payloads in SDNS" should be "software-defined networks (SDNs)" |
| 3, 5, 6 | The effect-class symbol shows as "𝖲R / 𝖲C / 𝖲I". It should be ℰ (script E), as in the draft. This is a font conversion problem |

## 4. Smaller wording points

- Abstract: "Two limitations remain" is fine, but the Conclusion's "Three limitations stand out" now overlaps it. Consider keeping "Two costs remain" in the Abstract.
- 9 Discussion: "the watermark derived from in-band beacons was effective only when a single receive queue and a single inspection worker were present behind the covered beacons" garbles the condition. Suggested fix: "a watermark carried by in-band beacons was safe only when a single receive queue and a single inspection worker kept each beacon behind the frames it covers".
- 2 Related work: "This requirement significantly influences the design of SSF". Suggested fix: "This requirement constrains SSF: order egress is never speculative".
- 3 Threat model: the "pinned to the inline path" requirement is stated twice in a row.

## 5. End matter

- **AI declaration:** your file names only Grammarly. That leaves out Perplexity Computer, which produced the first draft of the text. Suggested wording:
  "During the preparation of this work the author used Perplexity Computer (Perplexity AI) to prepare an initial draft of the text from the author's outline and results, and Grammarly to improve readability and language. The author subsequently rewrote the text, reviewed and edited the content as needed, and takes full responsibility for the content of the publication."
  The journal allows AI in writing only to improve readability and language (https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors). The editor may ask about the first-draft use, but disclosing it is the safe course. Section 7.1 correctly still discloses the AI coding assistant.
- **Competing interest:** your file has a reworded version with a [CONFIRM] note. Use the exact text you confirmed as approved on 2 Dec: "The author is employed by Marex as a Vice President, Network Engineering. This research was carried out independently, was not funded by the employer, and does not describe the employer's systems. The author declares no other known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper."
- **Data availability:** your file still has the old "will be made available ... [CONFIRM]" text. The repository is public, so use: "The simulator, testbed scripts, unit tests and per-run summary results are available at https://github.com/sbalakr6/speculative-secure-forwarding-sim."
- **Title block:** your file has no author, affiliation, email or ORCID. The LaTeX version has them (Independent researcher, Chicago, IL, USA).
