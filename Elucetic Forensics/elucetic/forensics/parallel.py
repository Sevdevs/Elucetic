"""Runs the plugins of an analysis a few at a time. Each is a program of its own
that reads the same read-only evidence, so they don't have to wait for each
other. Results come back in the order the plugins were given, so reports,
warnings and fingerprints don't depend on which one happened to finish first."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Sequence, TypeVar

from ..config import get_settings

T = TypeVar("T")
R = TypeVar("R")


def at_once() -> int:
    return max(1, min(get_settings().plugins_at_once, os.cpu_count() or 1))


def run_all(items: Sequence[T], work: Callable[[T], R], done: Callable[[int, T], None]) -> list[R | Exception]:
    """work(item) for every item. An exception is returned in the item's place;
    ``done(how many, item)`` is called on this thread as each one finishes."""
    out: list = [None] * len(items)
    with ThreadPoolExecutor(at_once(), thread_name_prefix="elucetic-plugin") as pool:
        jobs = {pool.submit(work, item): i for i, item in enumerate(items)}
        try:
            for n, job in enumerate(as_completed(jobs), start=1):
                i = jobs[job]
                try:
                    out[i] = job.result()
                except Exception as exc:  # noqa: BLE001 - the caller decides what each failure means
                    out[i] = exc
                done(n, items[i])
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return out
