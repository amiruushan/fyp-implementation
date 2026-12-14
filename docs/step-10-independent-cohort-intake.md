# Step 10: independent-cohort access and intake decision

**Status (14 December 2026): access packet and local archive preflight prepared; cohort not obtained; no-go for training or held-out evaluation.** The researcher confirmed that they do not currently have the full LNU-Phish no-screenshots archive or written use permission. No new data was scored, no detector was trained, and no method-validation or final outcome was opened in this step.

## Decision from current primary sources

| Candidate | Evidence relevant to this study | Intake decision |
| --- | --- | --- |
| [LNU-Phish, author page](https://lnu-phish.github.io/) | The authors publicly describe URL, raw HTML, source feed, capture information, and a 550 MB no-screenshots release explicitly useful for problem-space perturbations. The 99-record local snippet audit found a scheme/class shortcut (all 59 benign URLs lacked a scheme; all 40 phishing URLs included one), and the author page's total conflicts with the sum of its class counts. A formal dataset license and permission for this exact study were not located on that page. The public OneDrive archive link returned HTTP 403 to a header request and a 1 KB range request from this environment on 14 December 2026. The author-hosted checksum endpoint returned `CADE413FF41A1D7B5CA528336E3B9E8A579540219CCCD5963D001F67CE6B18A1`. | **First access target.** Ask the author for a working no-screenshots download and written confirmation of permitted local offline adversarial-robustness analysis, retained derived models/aggregates, and publication/redistribution limits. Access alone is not an intake pass. |
| [PhiShark 2026, provider page](https://phishark2026dataset.com/) and [access conditions](https://phishark2026dataset.com/access-terms/) | The release advertises row source/timestamps and available raw page artifacts, but access requires manual academic approval and a signed data-use agreement. Its published terms say the data must not be used to facilitate evasion. The proposed source-edit attacks may fall under that prohibition even though they are inert and offline. | **Do not use for this attack protocol under the current terms.** A signed DUA or a written provider determination explicitly allowing this particular evaluation would be necessary before reconsideration. Do not represent an ordinary academic access approval as evasion permission. |
| [PhreshPhish v1.0.1, maintainer card](https://huggingface.co/datasets/phreshphish/phreshphish) and [maintainer clarification](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14) | URL/HTML pairs and scrape dates are available, but the maintainers do not release per-row source-feed attribution. The card limits use to anti-phishing research; the maintainer says the data cannot be used to make better phishing pages. The full HTML release is large, and a local 100-row train convenience sample is insufficient for confirmation. | **Backup for an explicitly defensive external study only after scope clarification.** It does not satisfy the current row-source provenance gate, and its test split must remain unopened. |
| [WikiPhish, author page](https://www.hornetsecurity.com/en/wikiphish/) | Potential URL/HTML/screenshot cohort, but access and row-level provenance/use rights are unverified in this project. | Backup lead, not a ready cohort. |

The public LNU page's stated total is 23,364 while its listed 7,861 phishing and 15,773 legitimate counts sum to 23,634. Do not repair that discrepancy by inference; measure the actual archive and report the mismatch. The LNU collection is from 2019 and cannot by itself support a claim about 2026 phishing prevalence or prospective deployment. Its acquisition feeds differ by class, so a source/class shortcut audit remains mandatory even if scheme formatting is normalized.

## Access request for the researcher to send

**This request has not been sent.** The author page gives Giovanni Apruzzese's contact `giovannia@ru.is` and asks for `LNU-Phish` in the subject and the requester's affiliation. The researcher should verify the institutional contact and ethics scope before sending.

**Subject:** LNU-Phish access and offline robustness-use clarification

> Dear Dr. Apruzzese,
>
> I am [verified name], a final-year researcher at [verified institution], supervised by [verified supervisor]. I would like to use the LNU-Phish no-screenshots URL/HTML release for a noncommercial, offline study of phishing-detector robustness and factual cue disclosure.
>
> The study would fit detectors to archived source and compare a truthful model-selected cue with a binary-verdict-only attacker. Candidate edits would be inert local changes to saved URL strings or HTML, with features re-extracted; we would not visit listed URLs, execute captured content, submit forms, or interact with observed services. We would publish aggregate outcomes and code, while keeping raw records out of our public repository.
>
> Could you confirm whether this exact offline adversarial evaluation is permitted, and what terms apply to storing the archive, retaining derived models, citing the dataset, and publishing aggregate results? The public no-screenshots OneDrive link currently returns HTTP 403 from our research environment. Is there an alternate download route or access procedure, and is the published SHA-256 `CADE413FF41A1D7B5CA528336E3B9E8A579540219CCCD5963D001F67CE6B18A1` still current?
>
> We also plan to audit per-record source feed and capture date, URL scheme availability, and overlap with our prior CompPhish study before any training or held-out test. Please let us know whether the full release includes these fields for every record, and whether there is an explanation for the 23,364 total versus 23,634 summed class counts on the dataset page.
>
> Thank you,
> [verified name, institutional email, affiliation]

No assistant message or email to the author has been sent. The project owner should send or approve an external message explicitly; the public report does not disclose raw phishing records.

## Read-only archive preflight prepared

The `preflight-lnu-full` command verifies the exact author-published no-screenshots SHA-256 pinned above, then inspects only ZIP central-directory metadata. It rejects duplicate or unsafe paths, symlinks, screenshot/image members, and a directory layout without the five expected source JSON files. Its aggregate contains member counts, compressed/uncompressed byte totals, encryption and compression flags, and source-JSON sizes. It does **not** decrypt/read JSON records, inspect URLs or HTML, score models, or establish that the cohort passes the later schema, rights, shortcut, overlap, and feasibility gates. An unfamiliar but legitimate archive layout will fail closed and require a documented parser update.

After obtaining the archive and written terms, place both files in ignored local storage and run:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl preflight-lnu-full \
  --archive .runs/step10-cohort/LNU-Phish_noScreenshots.zip \
  --published-sha256 .runs/step10-cohort/LNU-Phish_noScreenshots-SHA256 \
  --output-dir .runs/step10-preflight
```

The output directory must not already exist. The command has not been run on the full archive because it is unavailable. Synthetic ZIP-directory tests cover the expected five-source layout and rejection of traversal, duplicate, image, symlink, and wrong-checksum cases. The existing snippet audit remains separate and unchanged.

## Intake gates after access

1. **Rights and immutable input:** save the author's written reply and exact use terms in the private research record. Download the no-screenshots archive into ignored local storage. Verify its SHA-256 against the author-hosted checksum and record byte size, retrieval date, and archive version. Refuse to process an unexpected checksum or unsafe member path.
2. **Full schema:** enumerate all records without executing HTML or requesting URLs. Count labels, source feeds, capture dates, URL/HTML availability, malformed records, duplicates, and source/class contingency. Reconcile the publisher's total/class-count mismatch empirically; do not silently drop records.
3. **Shortcut and representation audit:** quantify URL scheme availability by class and source across the full archive, including any difference from the 99-record snippet. Preserve raw URL strings. Any scheme-agnostic model representation must be declared uniformly across classes before fitting; never invent a missing `https://` prefix. Reassess the twelve-feature registry and URL-character model for this archive.
4. **Independence and exposure:** remove or mark the already inspected LNU snippet and any overlapping URL, registrable-domain, HTML-template, or campaign groups against CompPhish and other FYP-exposed data. Keep group identifiers and raw source private. A different dataset name does not prove independent observations.
5. **Prospective split and feasibility:** form group-atomic train/development/held-out partitions; predeclare label/source/date handling and the all-start M-versus-trained-V endpoint. On development only, fit detectors, test source-edit reachability, cue coverage, query costs including V's train probes, group count, and interval precision. Freeze a new protocol only if the predeclared gates pass. Do not inspect held-out attack outcomes to choose the grammar, detector, or budget.
6. **Publication boundary:** use labels such as *archived-source prediction flip* unless separately testing page functionality. Report the 2019 collection window, class/source confounding, model representation, eligible coverage, negative results, and limitations. Do not claim real-world evasion, a privacy guarantee, or 2026 temporal generalization from this archive.

**Next dependency:** a working full archive plus explicit written use terms from the LNU authors or another candidate that meets these gates. Until then, the existing Step 7–8 implementation remains a development-only exploratory result. This step does not change the Step 8 confirmation no-go.
