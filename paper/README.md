# Step 9 working manuscript

`manuscript.tex` is a revised research draft based on the older PoC TeX at `fyp-poc/paper/manuscript.tex`, as requested by the researcher. It incorporates the separate random-cue freeze, the CompPhish development source-edit pilot, and the later Phish360 development no-go. It does not reproduce every paragraph of the supplied 17-page PDF. Read [STEP09_AUDIT.md](STEP09_AUDIT.md) and [STEP16_AUDIT.md](STEP16_AUDIT.md) before editing or submitting; several author declarations and references still need verification.

The `template/` files and original result figure were copied from the older PoC paper so the manuscript has an editable IEEE Access layout. They are formatting assets, not new experimental evidence.

With a local `pdflatex` installation, run `./paper/build.sh` from the repository root. The script uses a temporary build directory and writes `paper/manuscript.pdf`. A TeX engine was unavailable during Steps 9 and 16, so this branch contains no newly compiled PDF. Once built, inspect every PDF page, verify tables and bibliography against the source records, and make the author-approved final changes before submission.
