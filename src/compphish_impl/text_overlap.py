"""List word sequences that the manuscript shares with other texts.

This is a plain comparison with the given files only. It is not a plagiarism
check against published literature, and it does not detect paraphrase.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def words(text: str) -> list[str]:
    text = re.sub(r"[\u00ad\u2010-]\s*\n\s*", "", text)  # rejoin words split at line ends
    for ligature, letters in (("\ufb01", "fi"), ("\ufb02", "fl"), ("\ufb00", "ff"), ("\ufb03", "ffi"), ("\ufb04", "ffl")):
        text = text.replace(ligature, letters)
    return re.findall(r"[a-z0-9]+", text.lower())


def manuscript_words(tex: str) -> list[str]:
    """The abstract and body, without references, biographies, tables of settings or commands."""
    body = tex.split(r"\begin{abstract}", 1)[1].split(r"\begin{thebibliography}", 1)[0]
    body = re.sub(r"(?<!\\)%.*", "", body)
    body = re.sub(r"\\(cite|label|ref|eqref|url|nolinkurl|includegraphics|begin|end)\*?(\[[^]]*\])?\{[^}]*\}", " ", body)
    return words(re.sub(r"\\[a-zA-Z]+\*?|[{}$~\\]", " ", body))


def shared_runs(first: list[str], second: list[str], minimum: int) -> list[str]:
    """Maximal runs of at least ``minimum`` words in ``first`` whose windows all occur in ``second``."""
    known = {tuple(second[i:i + minimum]) for i in range(len(second) - minimum + 1)}
    runs, start = [], None
    for i in range(len(first) - minimum + 2):
        hit = i <= len(first) - minimum and tuple(first[i:i + minimum]) in known
        if hit and start is None:
            start = i
        elif not hit and start is not None:
            runs.append(" ".join(first[start:i - 1 + minimum]))
            start = None
    return runs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manuscript", type=Path, required=True, help="LaTeX source")
    parser.add_argument("--texts", type=Path, required=True, help="Folder of .txt files")
    parser.add_argument("--minimum-words", type=int, default=8)
    args = parser.parse_args(argv)
    mine = manuscript_words(args.manuscript.read_text(encoding="utf-8"))
    result = {"manuscript_words": len(mine), "minimum_words": args.minimum_words, "texts": {}}
    for path in sorted(args.texts.glob("*.txt")):
        other = words(path.read_text(encoding="utf-8", errors="replace"))
        runs = shared_runs(mine, other, args.minimum_words)
        result["texts"][path.stem] = {"words": len(other), "shared_words": sum(len(run.split()) for run in runs),
                                      "runs": runs}
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
