# Step 26 protocol: do truthful explanations undo detector rotation?

**Written before any Step 26 run on phishing data.** The code has only been run on made-up data. The settings are in `configs/detector_rotation_v1.json`, and the code refuses any other version of that file.

## Idea

With one fixed detector, an explanation is computed from the page and the detector. An attacker who sees the page and has learned enough gains nothing from it. This is known for ideal users ([Guo et al.](https://arxiv.org/abs/2506.22740), Proposition 1), and it fits Step 20.

That argument needs a fixed detector. A known defence rotates several detectors, so that learned attacks transfer badly. The attacker then does not know which detector is active, and **a truthful explanation can reveal it**.

**Main question:** does a truthful cue give back to the attacker what rotation took away?

**Repair to test:** a *pool cue* names the feature that most lowers the average score of the pool. It is a true statement about the system, and it is the same whichever detector is active.

## How the idea was chosen

Three ideas were tried in a separate pilot folder on data without phishing pages, each with a go/no-go rule fixed before its run. The first two failed (how much of an explanation's value lasts, and how many learning verdicts a cue is worth). The third, this one, was formed from the first failure and passed. The pilot used pools whose detectors differ by design, which favours the idea. The choice of two queries as the main limit also comes from the pilot, where the effect was smaller at three and below 5 points at five.

Every page used here was opened by earlier steps, so **every result is exploratory**. A confirming test needs pages that no step has used. Phish360 is not used.

## Proposition (what an explanation adds when the detector is hidden)

Let the attacker see the page X and know every verdict of every detector in the pool, but not which detector H is active. Let E be the explanation and let success be between 0 and 1.

1. The gain from E is at most the mean total variation between P(H | X, E) and P(H | X), and so at most sqrt(I(E; H | X) / 2), with information in nats.
2. If E depends only on X and the pool, the gain is zero. With a single detector, every explanation computed from the page and the detector has zero gain.

**Proof.** Fix X = x. A plan a (an order of changes) succeeds with probability u(a, h) in [0, 1] under detector h. Without E the best value is V(p) = max over a of the mean of u(a, h) under p = P(H | x). With E = e it is V(p_e). If a_e is the best plan under p_e, its mean under p differs from its mean under p_e by at most TV(p_e, p), so V(p_e) <= V(p) + TV(p_e, p). Averaging over e and x gives the first bound. Pinsker's inequality gives TV <= sqrt(KL(p_e || p) / 2), and Jensen's inequality moves the mean inside the root, where the mean of KL is I(E; H | X). If E is a function of X and the pool, then p_e = p. A single detector has only one h. ∎

The argument is a standard one from decision theory. It holds for an attacker with full knowledge of the pool. A learning attacker can gain more or less, because a cue can also speed up learning. The experiment measures that attacker.

## Design

| Item | Value |
| --- | --- |
| Data | CompPhish feature vectors with the partitions of Step 20: detectors on training, thresholds and attacker learning on development, evaluation on the opened final partition |
| Pool | Four detectors of one type, each on a random half (6) of the 12 features, Step 5 settings, threshold at 2% false positives on development |
| Recall floor | A feature set is redrawn until development recall is at least 30%. Redraws are reported |
| Pools | Five, from fixed seeds |
| Rotation | One random detector serves a page and stays for all queries on it. Learning pages are served the same way |
| Evaluated | Every pair of a phishing page and a pool detector that detects it, with equal weight |
| Attacker | Step 20's, with 150 learning pages from distinct groups, 20 draws, learners chosen at two queries |
| Types | **Boosting is the main detector.** Logistic regression is secondary |

**Arms under rotation:** no cue, the active detector's model-selected cue, a random cue (placebo), the pool cue, and the detector's identity. **Single-detector arms:** the same attacker, trained and evaluated on one detector at a time, without and with the cue. They use exactly the same evaluated pairs.

**Sensitivity:** the same study with pools whose detectors share all 12 features and differ only in their training groups (a random half each). Such detectors have similar weaknesses, so rotation should protect less.

## Comparisons and rules, fixed now

At two queries, boosting, different features. Intervals: 98.75% each (four comparisons), 10,000 resamples of connected groups, margin 5 points, and the four labels of Step 20.

| Comparison | Meaning |
| --- | --- |
| Single detector minus rotation, no cue | What rotation protects |
| Cue minus no cue, under rotation | What the explanation gives back |
| Cue minus random cue, under rotation | The placebo check |
| Pool cue minus no cue, under rotation | Whether the repair leaks |

- **Explanations undo rotation:** the first three are all "positive" (interval above zero and estimate at least 5 points).
- **Rotation did not protect:** the first is not positive. The question is then not answered.
- **They do not undo it:** the first is positive and the second is "no material effect".
- **Unclear:** anything else.
- **The repair works** only if the pool cue is "no material effect", or its interval lies below zero.

Limits 3, 5, 10 and 20, logistic regression, the sensitivity pools, the identity arm and each pool on its own are descriptive. The report also gives the detectors' recall and false positives, how often each cue is shown, how often the pool cue is also true for the active detector, and the exact gain and bounds for the fully informed attacker of the proposition.

## Checks and limits

- The run stops if a hash, the group minimum (200), the recall floor or the information bound fails. Separate code replays every saved order and recounts every rate.
- It runs once. Null and unfavourable results are reported in full. Only the aggregate is committed.
- The results will hold for these pools, changes and learning sizes. Intervals do not cover new pools. With five pools, the spread between them is shown instead.
- Real systems may rotate per query or combine detectors. This is not tested.
- A pool of weaker detectors can cost recall. Rotation is studied as a known defence, not recommended.

## Command

```bash
cd "/Users/amiruushan/Documents/Final Year/FYP/implementations - December/fyp-implementation"
git fetch origin claude/project-thread-a0lo5h && git switch claude/project-thread-a0lo5h && git merge --ff-only FETCH_HEAD
POC="/Users/amiruushan/Documents/Final Year/FYP/New 21/fyp-poc"
MATRIX="$(find "$POC" -name compphish_v4_feature_matrix.csv | head -1)"
REGISTRY="$(find "$POC" -name compphish_v4_feature_registry.json | head -1)"

PYTHONPATH=src .venv/bin/python -m compphish_impl.detector_rotation_study \
  --config configs/detector_rotation_v1.json \
  --candidate-grammar configs/compphish_vector_studies_v1.json \
  --training-config configs/detector_training_v1.json \
  --matrix "$MATRIX" --registry "$REGISTRY" \
  --step05-aggregate data/manifests/step05_detector_baselines_aggregate.json \
  --output-dir .runs/step26-detector-rotation
```
