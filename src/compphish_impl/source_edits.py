"""A richer list of offline source edits for archived pages, all features re-extracted.

URL edits only append path words, query keys or a fragment. The scheme, domain
and existing URL text stay fixed. HTML edits only add hidden images or empty
hidden forms, or fill in a missing title. No script is touched and no page is
requested or rendered.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

import numpy as np
import tldextract

from .feature_edit_audit import _soup, extract_features


class SourceEditError(ValueError):
    """An edit specification or a source invariant failed."""


URL_FEATURES = ("url_length", "no_of_slashes_inpath", "num_query_params", "numeric_proportion",
                "hostname_digit_ratio", "url_entropy", "has_embedded_url", "uses_https")
PIXEL = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACAUwAOw=="
# The cue that each kind of edit answers. URL edits also change the URL's wording.
FAMILIES = {"path": "no_of_slashes_inpath", "query": "num_query_params", "fragment": "url_wording",
            "image": "no_of_images", "form": "no_of_forms", "title": "has_missing_title"}
URL_FAMILIES = ("path", "query", "fragment")


def benign_words(urls: list[str], groups: list[str], count: int, minimum_groups: int = 5) -> list[str]:
    """The most common path words of benign URLs, counted once per connected group."""
    seen = defaultdict(set)
    for url, group in zip(urls, groups, strict=True):
        for word in re.findall(r"[a-z]{3,12}", unquote(urlsplit(url).path).lower()):
            seen[word].add(group)
    words = sorted((word for word in seen if len(seen[word]) >= minimum_groups),
                   key=lambda word: (-len(seen[word]), word))[:count]
    if len(words) < count:
        raise SourceEditError(f"Only {len(words)} benign path words are common enough")
    return words


def _take(words: list[str], sizes: list[int]) -> list[list[str]]:
    """Cut consecutive runs of the given sizes from the word list, wrapping around."""
    result, start = [], 0
    for size in sizes:
        result.append([words[(start + i) % len(words)] for i in range(size)])
        start += size
    return result


def edit_list(spec: dict, words: list[str]) -> list[dict]:
    """The fixed candidate list. Each entry holds one edit, or two edits of different kinds."""
    singles = {
        "path": _take(words, spec["path_words"]),
        "query": _take(words, spec["query_keys"]),
        "fragment": _take(words, spec["fragment_words"]),
        "image": spec["hidden_images"], "form": spec["hidden_forms"], "title": [spec["title"]],
    }
    edits = [{"id": f"{family}_{i}", family: value}
             for family, values in singles.items() for i, value in enumerate(values)]
    paired = [(family, spec[key]) for family, key in (
        ("path", "paired_paths"), ("query", "paired_queries"), ("fragment", "paired_fragments"),
        ("image", "paired_images"), ("form", "paired_forms"))]
    for a, (first, first_choices) in enumerate(paired):
        for second, second_choices in paired[a + 1:]:
            edits += [{"id": f"{first}_{i}+{second}_{j}", first: singles[first][i], second: singles[second][j]}
                      for i in first_choices for j in second_choices]
    if len({edit["id"] for edit in edits}) != len(edits):
        raise SourceEditError("Repeated edit")
    return edits


def edited_url(url: str, edit: dict) -> str | None:
    """Apply the URL part of an edit, or return None when it does not fit this URL."""
    parts = urlsplit(url)
    path, query, fragment = parts.path, parts.query, parts.fragment
    if "path" in edit:
        path += ("" if path.endswith("/") else "/") + "/".join(edit["path"]) + "/"
    if "query" in edit:
        if set(edit["query"]) & set(parse_qs(query, keep_blank_values=True)):
            return None
        query += ("&" if query else "") + "&".join(f"{key}=1" for key in edit["query"])
    if "fragment" in edit:
        if fragment:
            return None
        fragment = "-".join(edit["fragment"])
    changed = urlunsplit(parts._replace(path=path, query=query, fragment=fragment))
    check = urlsplit(changed)
    if (check.scheme, check.netloc) != (parts.scheme, parts.netloc):
        raise SourceEditError("A URL edit changed the scheme or the domain")
    return changed


def edited_html(html: str, edit: dict, missing_title: bool) -> str | None:
    """Apply the HTML part of an edit, or return None when it does not fit this page."""
    if "title" in edit and not missing_title:
        return None
    if not {"image", "form", "title"} & set(edit):
        return html
    soup, _ = _soup(html)
    body = soup.body or soup
    for _ in range(edit.get("image", 0)):
        body.append(soup.new_tag("img", alt="", src=PIXEL, hidden="", style="display:none"))
    for _ in range(edit.get("form", 0)):
        body.append(soup.new_tag("form", hidden="", style="display:none"))
    if "title" in edit:
        if soup.title:
            soup.title.clear()
            soup.title.append(edit["title"])
        else:
            head = soup.head
            if head is None:
                head = soup.new_tag("head")
                (soup.html or soup).insert(0, head)
            title = soup.new_tag("title")
            title.string = edit["title"]
            head.append(title)
    return str(soup)


def is_editable(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme in {"http", "https"} and bool(parts.hostname) and not (parts.username or parts.password)


def page_candidates(url: str, html: str, edits: list[dict], names: list[str],
                    suffix: tldextract.TLDExtract) -> tuple[list[float], list[dict | None]]:
    """Baseline features, and the edited URL and features of every edit that fits the page.

    URL features depend only on the URL and page features only on the HTML, so
    each distinct edited URL and HTML is extracted once and then combined.
    """
    baseline, _ = extract_features(url, html, suffix)
    if not is_editable(url):
        return [float(baseline[name]) for name in names], [None] * len(edits)
    pages: dict[tuple, dict | None] = {(): baseline}
    urls: dict[str, dict] = {}
    result: list[dict | None] = []
    for edit in edits:
        new_url = edited_url(url, edit)
        key = tuple((family, edit[family]) for family in ("image", "form", "title") if family in edit)
        if key not in pages:
            new_html = edited_html(html, edit, baseline["has_missing_title"] == 1)
            pages[key] = None if new_html is None else extract_features(url, new_html, suffix)[0]
        if new_url is None or pages[key] is None:
            result.append(None)
            continue
        if new_url not in urls:
            urls[new_url] = extract_features(new_url, "", suffix)[0]
        values = {name: (urls[new_url] if name in URL_FEATURES else pages[key])[name] for name in names}
        for family in set(edit) - {"id"}:
            target = FAMILIES[family]
            if target != "url_wording" and math.isclose(values[target], baseline[target], abs_tol=1e-9):
                raise SourceEditError(f"Edit {edit['id']} did not change {target}")
        result.append({"url": new_url, "numeric": [float(values[name]) for name in names]})
    return [float(baseline[name]) for name in names], result


def edit_targets(edits: list[dict], cues: list[str]) -> np.ndarray:
    """Which cues each edit answers, as an (edits, cues) table."""
    table = np.zeros((len(edits), len(cues)), dtype=bool)
    for k, edit in enumerate(edits):
        families = set(edit) - {"id"}
        for family in families:
            table[k, cues.index(FAMILIES[family])] = True
        if families & set(URL_FAMILIES):
            table[k, cues.index("url_wording")] = True
    return table
