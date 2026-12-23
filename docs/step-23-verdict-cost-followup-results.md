# Step 23 results: stopped at the placebo check

**There is no answer on whether real cues save more verdicts than random ones.** The run stopped before any final page was evaluated, as the [protocol](step-23-verdict-cost-followup-protocol.md) requires. It was run once.

The check compares two independent sets of random cues on development pages, for the hardened detector. Neither set carries useful information, so their costs should be close. The limit was 5%, and the numbers come from the [aggregate](../data/manifests/step23_followup_aggregate.json).

| Random cues shown | Difference in cost | Within 5% |
| --- | ---: | --- |
| One | 6.25% | **No** |
| Three | -3.51% | Yes |

**What this means:** in this setup, chance alone can move the cost by about 6%. That is too close to the 10% that was set as the smallest saving that matters. The comparison was therefore not precise enough to trust.

The likely cause is that few pages can be flipped on the hardened detector (12.7% of detected development pages), so the cost depends on a small number of flips. This was not tested.

## What follows

- More random draws or more page orders might reduce this noise. The protocol allowed one run and no further correction, so this was not tried.
- Step 22's 31.3% remains unusable as evidence for a cue. The 52.1% for the top three cues was not tested against random cues and also cannot be claimed.
- Steps 22 and 23 show **neither** that a cue saves verdicts on the hardened detector **nor** that it does not.
- Phish360 was not used, and its held-out part stays closed.
