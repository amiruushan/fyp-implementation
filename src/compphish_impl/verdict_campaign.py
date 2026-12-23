"""An attacker that learns while it attacks, with every verdict counted.

A campaign takes detected pages one at a time, each from its own group, until a
target number of pages has flipped. The first verdict on every page counts, and
so do all verdicts on pages that never flip. There is no separate practice.

Before each submission the attacker estimates every candidate's chance of a
flip. The estimate starts from a prior order and is then shrunk towards the
results seen so far in four steps: on all pages, on pages with the same visible
facts, after the same last failure, and under the same explanation.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import numpy as np

from .trained_attacker import AttackerError


@dataclass(frozen=True)
class CampaignPages:
    """What the attacker sees of each page, plus the verdict of every candidate."""

    context: np.ndarray    # (pages,), coarse visible facts
    available: np.ndarray  # (pages, candidates) bool
    flips: np.ndarray      # (pages, candidates) bool
    order: np.ndarray      # (pages, candidates), prior position of each candidate, 0 first
    key: np.ndarray        # (pages,), explanation shown, 0 for none
    hint: np.ndarray       # (pages,), candidate that must come first, or -1


@dataclass(frozen=True)
class Setting:
    """Choices the attacker makes before a campaign."""

    page_limit: int      # total queries per page, counting its first verdict
    strength: float      # weight of each broader estimate, in verdicts
    cue_order: bool = False  # start from the order that puts the explained features first
    cue_key: bool = False    # learn separately for every explanation


def prior_order(priority: np.ndarray, named_rank: np.ndarray | None = None) -> np.ndarray:
    """Position of every candidate: named candidates first, then by falling priority."""
    if named_rank is None:
        named_rank = np.zeros(priority.shape, dtype=int)
    index = np.arange(priority.shape[1])
    order = np.stack([np.lexsort((index, -row, named)) for row, named in zip(priority, named_rank)])
    return np.argsort(order, axis=1, kind="stable")


def with_explanation(pages: CampaignPages, cued_order: np.ndarray, key: np.ndarray,
                     setting: Setting) -> CampaignPages:
    """The attacker's view when it uses, or ignores, what it was shown."""
    return replace(pages, order=cued_order if setting.cue_order else pages.order,
                   key=key if setting.cue_key else pages.key)


def page_orders(groups: list[str], count: int, rng: np.random.Generator, resample: bool = False) -> np.ndarray:
    """Random page orders with one random page per group.

    With ``resample`` the groups are first drawn with replacement, once for all
    orders. A repeated group then acts as another group with the same pages.
    """
    names, index = np.unique(np.asarray(groups), return_inverse=True)
    sizes = np.bincount(index)
    members = np.zeros((len(names), sizes.max()), dtype=int)
    for g in range(len(names)):
        members[g, :sizes[g]] = np.flatnonzero(index == g)
    pool = rng.integers(0, len(names), len(names)) if resample else np.arange(len(names))
    chosen = rng.permuted(np.tile(pool, (count, 1)), axis=1)
    return members[chosen, (rng.random(chosen.shape) * sizes[chosen]).astype(int)]


def run_campaigns(pages: CampaignPages, orders: np.ndarray, setting: Setting, target: int,
                  record: bool = False) -> tuple[np.ndarray, np.ndarray, list | None]:
    """Total verdicts and flips of every campaign, and its submissions when recorded."""
    count, length = orders.shape
    size = pages.available.shape[1]
    if setting.page_limit < 2 or target < 1:
        raise AttackerError("A campaign needs a target and at least one submission per page")
    prior = 0.5 * (1 - pages.order / size)
    tables = [np.zeros((count, levels, size, 2)) for levels in
              (1, int(pages.context.max()) + 1, size + 1, int(pages.key.max()) + 1)]
    totals, flipped = np.ones(count, dtype=int), np.zeros(count, dtype=int)
    position, queries = np.zeros(count, dtype=int), np.ones(count, dtype=int)
    last, tried = np.full(count, size), np.zeros((count, size), dtype=bool)
    log: list | None = [[] for _ in range(count)] if record else None
    active = np.arange(count)
    while len(active):
        page = orders[active, position[active]]
        untried = pages.available[page] & ~tried[active]
        can = untried.any(axis=1)
        c, p, free = active[can], page[can], untried[can]
        flip = np.zeros(len(active), dtype=bool)
        if len(c):
            levels = (np.zeros(len(c), dtype=int), pages.context[p], last[c], pages.key[p])
            estimate = prior[p]
            for table, level in zip(tables, levels):
                cell = table[c, level]
                estimate = (setting.strength * estimate + cell[:, :, 1]) / (setting.strength + cell[:, :, 0])
            choice = np.where(free, estimate, -1.0).argmax(axis=1)
            hinted = (pages.hint[p] >= 0) & (queries[c] == 1)
            choice[hinted] = pages.hint[p][hinted]
            result = pages.flips[p, choice]
            for table, level in zip(tables, levels):
                table[c, level, choice, 0] += 1
                table[c, level, choice, 1] += result
            totals[c] += 1
            queries[c] += 1
            flipped[c] += result
            tried[c, choice] = True
            last[c] = choice
            flip[can] = result
            if log is not None:
                for campaign, k in zip(c, choice):
                    log[campaign].append((int(position[campaign]), int(k)))
        spent = ~(untried.sum(axis=1) > 1) | (queries[active] >= setting.page_limit)
        leaving = active[flip | spent]
        position[leaving] += 1
        queries[leaving] = 1
        last[leaving] = size
        tried[leaving] = False
        going = (flipped[active] < target) & (position[active] < length)
        started = np.zeros(count, dtype=bool)
        started[leaving] = True
        active = active[going]
        totals[active[started[active]]] += 1
    return totals, flipped, log


def campaign_cost(totals: np.ndarray, flipped: np.ndarray, target: int) -> np.ndarray:
    """Verdicts for the target. A campaign that ran out of pages is scaled up to it."""
    return totals * target / np.maximum(flipped, 1)
