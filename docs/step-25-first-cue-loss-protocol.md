# Step 25 protocol: the largest loss any first cue could cause an adaptive attacker

**Written before any Step 25 run on real data.** The code has only been run on made-up data. The settings are in `configs/first_cue_loss_v1.json`, and the code refuses any other version of that file. Prior work is in the [prior-art check](step-25-prior-art-check.md).

## Question and status

The attacker T learns an order from verdicts and recomputes it after each failure. Proposition 6 of the paper covers only attackers that return to a fixed order, so for T the paper has only the trivial bound.

**Main question: could any single first cue have lowered T's five-query success by 5 points or more?**

Every page used here was opened by earlier steps, and the losses of some cues are already public. **Every result is exploratory.** The Phish360 reserved partition stays closed. No detector is trained.

## Settings

| Setting | Pages / groups | Learning draws | Detectors |
| --- | --- | ---: | --- |
| CompPhish feature vectors (Step 20) | 589 / 425 and 759 / 539 | 20 | Logistic, boosting |
| CompPhish development source edits (Step 7) | 592, 762 and 957 pages | 1 | Logistic, boosting, URL-character |
| Phish360 development source edits (Step 15) | 256, 376 and 555 pages | 1 | The same three |

The source-edit attacker learned from one fixed set of pages. With one draw, the draw-aware and draw-blind values are the same.

## The forced first cue

T submits one change at a time and stops at the first negative verdict. The initial verdict counts as query one. After the forced tries, T continues with its own rule, which sees the forced failures. Three cue sets are run on every page, draw and query limit (2, 3, 5, 10, 20):

| Cue set | Forced first | Role |
| --- | --- | --- |
| `feature` | **One** change: the one T ranks best within the cued feature | Main. This is what `forced_cue`, M and policy B do |
| `candidate` | Any one single change | The k = 1 maximum |
| `whole_feature` | **All** changes of the cued feature, in T's order | Secondary. This is the literal wording of the request |

**Which cues count.** The maximum is taken over every feature that has a candidate change on the page. The random-cue arms draw from the same set, and stating such a feature's value is a true statement. It includes features that the model-based cue rule would never select. For the vectors, the maximum is therefore repeated over `nameable_feature`: features whose replacement by the training reference lowers the score, which is Step 20's rule for a cue. This is not repeated for source edits.

Pages without any candidate change have no cue and count as zero loss.

### A detail of T that had to be fixed

T's logistic learner refits after failures and drops the latest failure when fewer than 20 learning pages remain. Step 20 stored that result by the set of failures. The model used on one page could therefore depend on the order in which *another* page had failed. T would then not be a fixed rule per page, and an exact maximum would not be defined.

Step 25 first runs the original code and must reproduce the published rates. It then stores the refits by the order of failures and uses that version for every loss. The report gives both sets of rates and the number of page-draws that differ.

## Quantities

For page *i*, draw *d*, cue *c* and query limit *q*:

L(i, d, c; q) = [T succeeds within q] - [T succeeds within q when c goes first].

- **Draw-aware loss:** the worst cue for each page and draw, averaged over draws, then pages.
- **Draw-blind loss:** each cue averaged over draws, then the worst cue for each page, averaged over pages.
- **With the option of no cue:** the same, with negative values set to zero. Policies that may stay silent, such as M and B, are compared with this version.
- **Split draws (vectors, descriptive):** the worst cue is chosen on half the draws and scored on the other half. The draw-blind maximum otherwise partly selects noise.
- **Displacement room** D_1(q), the worst loss if the attacker *resumed* T's order, and the difference between that and the actual worst loss. The difference is the part caused by recomputing.

## Proposition (exact worst first cue)

**Assumptions.** (B1) Each page has a finite set of candidate changes. (B2) The detector is deterministic, so each change has one fixed verdict. (B3) For each learning draw, T is a fixed rule: its next change depends only on the page and the ordered list of its failures, with fixed tie-breaking. (B4) After the forced tries, the attacker continues with that rule. (B5) Each page has a finite, non-empty set of cues C_i. Let A(q) and B(q) be the draw-aware and draw-blind losses over the evaluated pages and draws.

1. **Exact.** A(q) and B(q) can be computed exactly with one run per page, draw and cue, plus one run without a cue.
2. **Sharp against every cue rule.** Any rule that picks one cue from C_i, even at random and even knowing every verdict, lowers T's mean success by at most A(q). A rule that does not know the learning draw lowers it by at most B(q), and B(q) <= A(q) <= P_T(q). Each of A(q) and B(q) is reached by some rule. If the rule may also show no cue, replace each page's maximum by its positive part.
3. **In every resample.** The same statements hold for every resample of page groups with the draws held fixed.
4. **Relation to Proposition 6.** If the attacker instead resumes T's order after k forced tries, its loss is at most D_k(q). For T this can fail: D_1(q) can be zero while A(q) is positive.

**Proof.** (1) By B1 to B4 each run is a deterministic sequence of at most q - 1 submissions, so each L is a computable number in {-1, 0, 1}. By B5 the maxima are over finite sets. (2) Fix a page and draw. A rule's expected loss there is a weighted average of the values L(i, d, c; q), so it is at most their maximum. Averaging over draws and pages gives A(q). A rule that does not know the draw uses the same weights in every draw, so its loss on a page is a weighted average of the draw means and is at most the largest of them. Averaging over pages gives B(q). Choosing a maximiser on each page, or page and draw, gives equality. The mean of maxima is at least the maximum of means, so B(q) <= A(q). A loss of 1 needs a success of T, so A(q) <= P_T(q). Allowing silence adds an option with loss 0. (3) A resample reweights pages with non-negative weights, and the maximum is taken within a page, so the argument in (2) is unchanged. (4) The first claim is Proposition 6. For the second, Table S10 of the paper gives D_1(4) = 0 and a loss of 20 points for change c. The tests reproduce it. ∎

**Limits of the proposition.** The values are exact only for the evaluated pages, candidate changes and learning draws. A(q) says nothing about unseen pages without the interval, and the interval does not cover new learning draws. With few draws, B(q) tends to overstate the loss a draw-blind defender could reach. The result does not cover cues that reveal new changes, or attackers that use a cue in another way. An attacker can always avoid the loss by ignoring the cue.

## Decision rule, fixed now

- **Main value:** draw-aware loss, cue set `feature`, five queries, for each of the eight settings.
- **Interval:** 95% percentile interval from 10,000 resamples of connected groups, seed 20261227. The intervals are pointwise, with no correction for eight settings.
- **Answer:** "yes" if the lower end is at least 5 points, "no" if the upper end is below 5, otherwise "unclear".
- The same rule is applied to the other cue sets and versions, as secondary results. If `whole_feature` gives another answer than `feature`, both go in the headline.
- **Policy B:** its loss is reported beside the worst loss on the same 555 pages at every limit, with the paired difference and interval. M and `forced_cue` are treated the same way.
- Results at 2, 3, 10 and 20 queries are descriptive. A zero-width interval means that no resample changed the value, not that there is no uncertainty.

## Checks

The run stops without a result if any of these fails:

1. T and `forced_cue` reproduce the Step 20 rates at all five limits, within 1e-9 points, with the same learners.
2. The Step 7 and Step 15 replays equal their public aggregates. T, M and policy B give the published flip counts at all five limits.
3. No observed loss of `forced_cue`, M or B exceeds the worst loss for the same page, draw and limit. The `forced_cue` arm here uses the order-keyed version of T.
4. For the fixed registry order (vectors), no enumerated loss exceeds D_k(q) on any page.
5. An attacker that resumes never loses more than D_1(q) on any page.
6. Separate code checks every saved order and recounts the losses of every cue set.

**Known before the run:** T flips 3.34% of CompPhish pages for the URL-character detector, so a five-point loss is impossible there. The five-query results of M, B, `forced_cue` and 100 random-cue seeds are public and show small losses. These facts make "no" likely for several settings.

## Rules for the run

- Protocol, configuration and code are committed first. Each part is run once. A failed check is reported, not tuned away.
- Every setting and cue set is reported, including null and unfavourable results.
- Only the two aggregate files are committed. Saved orders and group names stay in the ignored `.runs` folder.
- Steps 7, 15 and 20 are replayed only to rebuild T. Their results do not change.

## Commands

Both parts read the PoC folder without changing it. The first command block only finds the input files.

```bash
cd "/Users/amiruushan/Documents/Final Year/FYP/implementations - December/fyp-implementation"
git fetch origin claude/project-thread-a0lo5h && git switch claude/project-thread-a0lo5h
POC="/Users/amiruushan/Documents/Final Year/FYP/New 21/fyp-poc"
MATRIX="$(find "$POC" -name compphish_v4_feature_matrix.csv | head -1)"
REGISTRY="$(find "$POC" -name compphish_v4_feature_registry.json | head -1)"
RAW="$(dirname "$(find "$POC" -name All_HTML.zip | head -1)")"

PYTHONPATH=src .venv/bin/python -m compphish_impl.first_cue_loss vectors \
  --config configs/first_cue_loss_v1.json \
  --step20-config configs/compphish_cue_aware_vector_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --matrix "$MATRIX" --registry "$REGISTRY" \
  --step05-model-dir .runs/step05-train-verified/models \
  --output-dir .runs/step25-first-cue-vectors

PYTHONPATH=src .venv/bin/python -m compphish_impl.first_cue_loss sources \
  --config configs/first_cue_loss_v1.json \
  --step07-config configs/attack_development_v1.json \
  --matrix "$MATRIX" --registry "$REGISTRY" --raw-dir "$RAW" \
  --step06-plans .runs/step06-cues-verified/paired_plans.jsonl \
  --step05-model-dir .runs/step05-train-verified/models \
  --step15-config configs/phish360_dev_attacks_v1.json \
  --step18-config configs/phish360_bounded_cue_development_v1.json \
  --feature-cache .runs/step14-phish360-detectors-clean/private_train_dev_features.jsonl \
  --development-scores .runs/step14-phish360-detectors-clean/private_development_scores.jsonl \
  --step14-model-dir .runs/step14-phish360-detectors-clean/models \
  --phish .runs/step10-phish360/Phish360_phish.parquet \
  --output-dir .runs/step25-first-cue-sources
```

Return only the two `aggregate.json` files.
