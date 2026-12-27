# Step 25 prior-art check: worst first hints, and explanations priced in queries

Search date: 27 December 2026. The search used web queries on both ideas and closer reading of the papers below. Most were read through automated extraction of the arXiv text, not line by line, so check a paper before citing it. A search cannot prove that no equivalent exists.

**Result:**

- **(a) Worst-case loss from a misleading or forced first hint, for an adaptive attacker:** the general idea of bounding the harm of bad advice is well established. No paper was found that computes the exact worst first cue for a query-limited evasion attacker that recomputes its order.
- **(b) The value of an explanation measured in queries: already published as a general idea.** Several papers do this. What was not found is the exchange rate planned for Stage 2: how many *learning verdicts* one explanation replaces, at an equal query limit per page.

"First" should not be claimed for either.

## (a) Worst-case loss from a first hint

| Closest work | What it already does | What would still be new here |
| --- | --- | --- |
| [XAudit, Yadav et al.](https://arxiv.org/abs/2206.04740) | Counts queries with explanations and treats **worst-case truthful explanations**: an anchor can be correct and still add nothing. | Its worst case is an unhelpful explanation for an auditor. Ours makes an evasion attacker worse off than with no explanation. |
| [Search Games with Predictions](https://arxiv.org/abs/2401.01149) | Defines *robustness*: the worst expected search cost whether or not the hint is correct, and trades it against the gain from a good hint. | Ours is success under a query limit, for a given learned rule, evaluated exactly page by page. |
| [Learning-augmented query policies](https://arxiv.org/abs/2011.07385), [Tree Search With Predictions](https://arxiv.org/abs/2605.27490) | Query algorithms designed so that wrong predictions cost a bounded amount. (Seen in search results only.) | We do not design a robust searcher. We measure the exposure of an existing attacker. |
| [Bayesian optimisation with a function prior](https://arxiv.org/abs/2405.19098) | Black-box attack whose regret bound grows with the error of the prior, with an adaptive weight against bad priors. | It gives an upper bound through an unknown distance, not the exact worst hint. |
| [Pandora's Regret](https://arxiv.org/abs/2605.01936) | Prices a wrong search order by the extra tests before the true class. | Its order is fixed in advance. T recomputes after each failure. |
| [Feature Deception Problem](https://arxiv.org/abs/1905.04833) | A defender chooses the observed features that best mislead an attacker, on a budget. | The attacker makes one choice and has no query sequence. The displayed features are false; our cues are true. |

**Not new, and should not be claimed:** worst-case analysis of advice, the idea that a truthful explanation can be unhelpful, or taking a maximum over a finite list. The proposition in the protocol is elementary.

**What may still be new:** the exact worst first cue for a query-limited evasion attacker that relearns after each failure, split into the part that displacement explains and the part caused by recomputing, on real detectors.

## (b) The value of an explanation in queries

| Closest work | What it already does | What would still be new here |
| --- | --- | --- |
| [Quan et al.](https://arxiv.org/abs/2206.14004) | **Reports query savings from explanations** for evasion (more than 10 times in one soft-label setting) and an 84% cut for model extraction. | No count of learning queries for an attacker that learned earlier, and no break-even learning size. |
| [Milli et al.](https://arxiv.org/abs/1807.05185) | **Proves** that gradient explanations cut the queries needed to reconstruct a model by about the input dimension. MNIST: 10 against 1,000 queries. | Reconstruction, not evasion. Gradients on every query, not one cue. |
| [Linear extraction with counterfactuals](https://arxiv.org/abs/2602.09748), [XAudit](https://arxiv.org/abs/2206.04740) | Exact or bounded query counts with explanations, in some cases a single query. | Extraction and auditing. |
| [How Many Data Points is a Prompt Worth?](https://arxiv.org/abs/2103.08493) | **The same measuring device in language models:** the number of training examples that a prompt replaces, read from two learning curves. It also handles noisy and non-crossing curves. | The security setting, verdict-only learning and a fixed query limit. |
| [The Role of Learning in Evading ML-based NIDS](https://arxiv.org/abs/2602.10299) | Counts every training query and gives the number of attacks at which learning pays off (76 to 1,622). | No explanation was found in the part read. |

**What may still be new:** joining the last two rows for one truthful cue, that is, how many verdicts of prior learning a cue is worth to a query-limited evasion attacker, and how that value fades as the attacker learns. This is a new application of a known measure, not a new measure.

**Consequence for Stage 2:** its question remains usable with that narrower claim, and it must cite Quan et al., Milli et al. and Le Scao and Rush. This is the author's decision, because the instructions say to stop if an idea is already published.
