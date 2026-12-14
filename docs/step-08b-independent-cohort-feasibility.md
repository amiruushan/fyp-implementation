# Step 8b: independent URL/HTML cohort feasibility

Status: candidate search and **schema-only pilot completed** on 14 December 2026. No new detector was fitted, no attack outcome was calculated, and no method-validation or final outcome was opened. The [LNU-Phish snippet aggregate](../data/manifests/step08b_lnu_snippet_audit_aggregate.json) is committed; the 51 MB source ZIP and all URL/HTML records stay in ignored local output.

**Later decision:** the [Step 10 no-email Phish360 intake](step-10-independent-cohort-intake.md) supersedes the access recommendation below. The LNU author-contact route is optional; the researcher cannot pursue it.

## Requirements from the Step 8 gate

A new confirmation cohort needs paired archived URL and HTML, trustworthy phishing/benign labels, a collection date, row-level acquisition source or equivalent provenance, permission for offline adversarial robustness research, and enough independent connected groups after overlap removal and detector eligibility. Source edit candidates must have measured room for a five-query comparison with a trained binary-only attacker. Any live-page claim additionally needs separately approved functionality evidence. The former CompPhish final set cannot be reused as a fresh confirmation.

## Candidate search

| Candidate | Publicly documented strengths | Current obstacle | Decision |
| --- | --- | --- | --- |
| [LNU-Phish](https://lnu-phish.github.io/) | Authors describe URL/HTML records, per-record `websource` and capture information, and a 550 MB no-screenshot format intended for problem-space perturbation research. A public 50 MB snippet is checksum-verifiable. | The audited snippet has a URL-scheme/class shortcut and one fewer row than the author-page count. The site says 23,364 total records but its listed class counts sum to 23,634. A dataset license was not located on that page. The full no-screenshot archive was not downloaded or audited. | **Schema pilot only**; full URL and source audit, rights review, normalization policy, and likely detector redesign are needed. |
| [PhreshPhish v1.0.1](https://huggingface.co/datasets/phreshphish/phreshphish) | Official card lists 666,315 URL/HTML pairs, labels, capture dates, a temporal split, and CC BY 4.0 for anti-phishing research. A separate local 100-row *training* convenience sample has already been inspected in the FYP workspace. | Full train/test HTML is about 145/48 GB. The [maintainer states](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14) that row-level feed attribution is not released; some feed labels have restrictions. Use of the dataset to improve phishing pages is disallowed. Our offline attack-simulation scope and cross-archive overlap need a documented interpretation before using it for confirmation. | Possible **external exploratory validation** after rights and overlap review; fails the current row-source provenance gate. Do not open its test split yet. |
| [PhiShark 2026](https://phishark2026dataset.com/) | Provider describes 53,591 recent scans, phishing/benign labels, source and timestamps, and available raw page artifacts. | 23.97 GB restricted archive; academic application and signed data-use agreement. Its [published access conditions](https://phishark2026dataset.com/access-terms/) explicitly prohibit using the data to facilitate evasion. Whether the proposed offline robustness experiment is permitted requires a project-specific written determination from the provider. | **Do not use for the source-edit attack study under the currently published terms.** |
| [WikiPhish](https://www.hornetsecurity.com/en/wikiphish/) | Authors describe 110,606 URL/HTML/screenshot pages from Wikipedia references and phishing feeds. | Dataset access requires contacting the authors; row-level collection metadata and use terms were not verified here. | Backup candidate after access and schema review. |

The PhreshPhish paper describes phishing URLs from PhishTank, APWG, and Netcraft and benign URLs from browsing telemetry and brand search results; those are **dataset-level** source descriptions, not released row-level feed IDs. The dataset card's `date` is a capture date according to the [maintainer response](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14). None of these facts establishes zero URL, domain, or template overlap with CompPhish. The local 100-row PhreshPhish training convenience sample is not a benchmark or a sealed final set.

## Verified LNU-Phish snippet audit

The [authors' snippet](https://lnu-phish.github.io/resources/LNU-Phish_snippet.zip) matched their [published SHA-256](https://lnu-phish.github.io/resources/LNU-Phish_snippet-SHA256): `9228db6d8ce2ffb9870ba3425003c8d79392b1ee416295bea1122709311986b0`. The audit read only five fixed AES ZIP JSON members with `bsdtar`; it did not extract screenshots, render HTML, or request any recorded URL. All 99 records have nonempty HTML, a `websource`, a numeric capture date between 3 and 13 April 2019, and status 200.

| Check | Observed in public snippet |
| --- | ---: |
| Records | **99**: 59 benign, 40 phishing; author page says 100: 60/40 |
| Benign source groups | Alexa bottom 20, medium 19, top 20 |
| Phishing source groups | OpenPhish 20, PhishTank 20 |
| URL scheme absent | **59/59 benign**, **0/40 phishing** |
| Phishing scheme | 25 HTTP, 15 HTTPS |
| Empty HTML / duplicate literal URLs | 0 / 0 |
| Median / maximum HTML size | 32,147 / 576,074 bytes |

The missing scheme is a direct class shortcut for the current URL-character and twelve-feature detectors. Adding `https://` to benign strings would invent URL facts that the archive did not record; leaving them unchanged would make cross-dataset detector results hard to interpret. This finding is **limited to the 99-row snippet**. A full-archive scheme distribution and a predeclared, source-verified normalization rule are required before LNU-Phish can serve as a detector/attack cohort. The author-page 100-versus-99 discrepancy should also be resolved or reported.

The external search and this pilot do not change the [Step 8 no-go](step-08-pilot-and-freeze-decision.md). A dataset's publication, label, or temporal split does not by itself make our use of it independent; overlap with CompPhish and all prior FYP exposure must be audited before a prospective cohort is frozen.

## Reproduce the schema audit

Download the two author-hosted snippet files above into an **ignored local** directory, then run:

```sh
PYTHONPATH=src .venv/bin/python -m compphish_impl audit-cohort-snippet \
  --archive .runs/step08b-cohort/LNU-Phish_snippet.zip \
  --published-sha256 .runs/step08b-cohort/LNU-Phish_snippet-SHA256 \
  --output-dir .runs/step08b-audit
```

The command requires `bsdtar` with AES ZIP support. It checks the ZIP hash, path safety, expected member names, row schema, source/label consistency, URL scheme, date range, HTML presence, duplicate literal URLs, and output privacy. The output directory must not exist. Fourteen tests pass, including wrong-hash, path-traversal, class/source, and raw-data-output checks. A second audit reproduced the aggregate exactly.

## Next decision

The most direct route to the original confirmatory ambition is for the researcher to obtain a permitted cohort with the needed row-level provenance and archived HTML. PhiShark's current access conditions prohibit evasion use; academic approval alone does not clear this experiment, so obtain a written project-specific exception before considering it. If PhreshPhish is preferred, first settle whether the intended **offline adversarial evaluation** fits its anti-phishing use restriction and explicitly narrow any source-generalization claim. If LNU-Phish is preferred, obtain and audit the full no-screenshot archive before changing URL normalization or detectors. No candidate is ready for final scoring today.

The following historical **unsent draft** for PhiShark is superseded by the current published evasion restriction. Do not submit it as an ordinary access application for this source-edit study; first ask the provider whether it will consider a written exception for the exact offline protocol. Fill verified details only if the provider invites an application:

> I am [name], a final-year researcher at [institution], supervised by [supervisor]. I request access to the PhiShark 2026 metadata and available archived HTML for a noncommercial study of offline phishing-detector robustness. We compare the query cost of inert source edits under truthful model cues against a binary-verdict-only baseline. We will not visit listed URLs, execute archived content, submit forms, contact observed parties, or redistribute raw records. We will store the archive in [approved secure location] and publish only aggregate results. Please confirm whether this offline adversarial evaluation is permitted under the data-use agreement and whether row-level source, capture timestamp, label evidence, and HTML-availability fields can be provided. Our institutional ethics/handling reference is [verified reference, if applicable].
