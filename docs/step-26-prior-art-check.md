# Prior-art check: explanations and detector rotation (Steps 26 and 27)

Search dates: 27 December 2026, two separate searches. Most papers were read in part, or through automated extraction or summaries. **Read each one before citing it.** A search cannot prove that no equivalent exists, so "first" must not be claimed.

**Result:** no paper was found that measures how a truthful explanation reveals the active detector of a rotating pool and helps an attacker evade it, or that repairs this with a cue computed from the whole pool. The ideas around it are well studied.

| Closest work | What it already has | What stays new here |
| --- | --- | --- |
| [Geary and Gouk](https://arxiv.org/abs/2502.01313), strategic classification with randomised classifiers | **The nearest work.** The distribution over classifiers is public, but one is drawn per prediction. Randomisation is robust even when people pool their observations | A truthful explanation of each decision can reveal the draw and weaken that protection |
| [Cohen et al.](https://arxiv.org/abs/2402.08758), Bayesian strategic classification | The system releases true but partial information about its classifier, and the paper asks how much to release | Feature explanations as the information, a learned attacker with a query limit, measured evasion |
| [Xu et al.](https://arxiv.org/abs/1504.06058), security games with information leakage | A random defence loses value when the attacker partly sees the choice made | An ordinary explanation as the leak, in a detector |
| [Sethi et al.](https://arxiv.org/abs/1803.09162), describing Colbaugh and Glass (2012) and Vorobeychik and Li (2014) | Splitting features between classifiers and choosing one at random is a published defence, and a uniform choice is best against targeted attacks | No explanations. This supports the use of detectors with different features |
| [Rashid and Such](https://arxiv.org/abs/2302.00537), moving-target defences in malware detection | Parts of such defences can be fingerprinted from verdicts | The leak is the explanation, not the verdict |
| [Guo et al.](https://arxiv.org/abs/2506.22740) | An explanation adds nothing for an ideal user who sees the features and the prediction of a fixed model | A hidden, rotating model breaks that condition |
| [Double-edged Rashomon set](https://arxiv.org/abs/2511.21799) | Switching between good models helps robustness, and disclosing more models leaks training data | Explanations as the leak, and an attacker who identifies the active model |

**Not new, and must not be claimed:** that leaking a random choice weakens it, the bound in the Step 26 proposition, rotation or feature splitting as a defence, or deciding how much to disclose about a classifier.

**What may still be new:** that an ordinary truthful explanation is such a leak, how large the effect is for a learning attacker with a query limit, and a cue that avoids it.

The second search also found that the first one had missed the first three rows and the description of feature splitting as a defence.
