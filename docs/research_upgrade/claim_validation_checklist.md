# Research claim validation checklist

For each proposed manuscript result or figure, record the owning cohort, protocol version, frozen artifact SHA-256 and verification status in `claim_ledger.json`. Review these questions before using the claim:

1. Is the statement historical, development-only, exploratory, or genuinely held-out? Is a failed gate shown alongside it?
2. Are numerator, denominator, connected groups, exclusions, cue coverage, abstentions and budget (including initial verdict) stated?
3. Does the check use original paired observations, aggregate arithmetic, or a new computational run? Are those levels named accurately?
4. Is the interval reproduced from the original group input, seed, draw count, multiplicity, ordering and quantile rule? If not, mark it as reported.
5. Are model, feature registry, source, split and private trace hashes bound to the claim? Does a commit prove only chronology rather than first access?
6. Are class-source shortcuts, campaign overlap, timestamp gaps and rights restrictions disclosed?
7. Is a source-input prediction flip being mistaken for a functioning-page or deployed-site outcome?
8. Is recipient value supported by actual recipient data? If absent, leave it unclaimed.
9. Were negative results, all-start outcomes, and gate failures preserved rather than filtered away?
10. Can an authorised reviewer run the checker from documented inputs without accessing a reserved holdout or making a detector query?

**Release check:** raw URLs/HTML, private paired rows, candidate traces, models and third-party archives remain restricted until documented rights, ethics, privacy and security review. A checksum alone does not authorize redistribution.
