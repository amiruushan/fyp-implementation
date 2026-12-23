# Step 21 results: stopped at the design stage

**Experiment C did not reach its evaluation.** On the attacker's learning pages, a cue had 0.0 points of room, and 10 were required. The development partition was not scored, and no held-out page was used.

The rules are in the [protocol](step-21-phish360-cue-aware-source-protocol.md). There is therefore no estimate of the cue's effect on edited pages. **This is not evidence that the cue has no effect.** It shows that these edits and this detector cannot test it.

## Room check, URL-character detector

487 detected learning pages in 385 groups. Success is within five total queries.

| | [Version 1](../data/manifests/step21_design_v1_aggregate.json) | [Version 2](../data/manifests/step21_design_v2_aggregate.json) |
| --- | ---: | ---: |
| Edits | 59 | 40 |
| Fixed order | 0.00% | 4.07% |
| Trained attacker, no cue | 37.77% | 64.70% |
| Perfect hint | 37.77% | 64.70% |
| **Room (10 needed)** | **0.0 points** | **0.0 points** |
| Pages with a cue | 100% | 100% |
| Reachable pages | 180 | 312 |
| Flipped by the single best edit | 180 | 311 |

**One edit does nearly all the work in both versions.** In version 1 it is five query keys plus 30 hidden images. In version 2 it is a five-word URL fragment. An attacker learns that edit from verdicts, and a cue about one particular page then has nothing to add.

A likely reason is that this detector is a linear model. It adds up URL character patterns, so the same added text tends to push every page in the same direction. This explanation was not tested.

The two secondary detectors had too few detected learning groups (208 and 133, with 250 needed), so they were skipped.

## Why the second revision was not used

The protocol allows two revisions, and one was used. Version 2 had already removed the stacked edits, and the same pattern returned. Another list would have to be chosen because it leaves room for a cue, which would weaken any claim made from it.

## Deviations and corrections

- The first attempt at version 2 stopped before any outcome, because only 15 benign path words were common enough. A fixed word list replaced that rule.
- The protocol says that version 2 is weaker than version 1 by design. **That was wrong:** it flips more pages. The words mattered more than stacking.
- Version 1 was run twice. The second run added counts per edit, and all earlier values were unchanged.

## Held-out partition

It stays closed. Its conditions include a labelled result from this experiment, and there is none.
