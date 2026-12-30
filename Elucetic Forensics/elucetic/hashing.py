"""Reading evidence once, with everything that has to happen to its bytes done at
the same time: SHA-256, MD5 and writing the working copy each run on their own
thread while the next block is being read. The thread that is slowest sets the
pace, instead of the sum of all of them (hashlib and file writes both release
Python's lock)."""

from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable

BLOCK = 4 << 20


@dataclass
class Digest:
    sha256: str
    md5: str
    size: int


def _advise(fd: int, advice: str) -> None:
    try:
        os.posix_fadvise(fd, 0, 0, getattr(os, advice))
    except (AttributeError, OSError):
        pass  # not on this system: only the speed or the strictness below differs


def _write_all(out: BinaryIO, data: memoryview) -> None:
    while data:
        data = data[out.write(data):]


def digest(path: Path, *, copy_to: Path | None = None, md5: bool = False, from_disk: bool = False,
           progress: Callable[[int], None] | None = None) -> Digest:
    """Hash a file, and copy it at the same time when ``copy_to`` is given (the
    copy is on the disk, not only in memory, when this returns).

    ``from_disk`` drops what the system still has of the file in memory first. A
    copy that was just written would otherwise be checked against memory, which
    says nothing about what the disk really holds."""
    sha, md = hashlib.sha256(), hashlib.md5(usedforsecurity=False) if md5 else None
    size, block = 0, 0
    buffers = (bytearray(BLOCK), bytearray(BLOCK))
    out = open(copy_to, "wb", buffering=0) if copy_to else None
    try:
        with open(path, "rb", buffering=0) as src:
            if from_disk:
                _advise(src.fileno(), "POSIX_FADV_DONTNEED")
            _advise(src.fileno(), "POSIX_FADV_SEQUENTIAL")
            jobs = [sha.update] + ([md.update] if md else []) + ([lambda data: _write_all(out, data)] if out else [])
            if out is None and os.fstat(src.fileno()).st_size <= BLOCK // 4:  # too small for threads to be worth it
                while n := src.readinto(buffers[0]):
                    for job in jobs:
                        job(memoryview(buffers[0])[:n])
                    size += n
            else:
                with ThreadPoolExecutor(len(jobs), thread_name_prefix="elucetic-hash") as pool:
                    busy: list = []
                    while True:
                        # One buffer is filled while the other is being worked on.
                        n = src.readinto(buffers[block])
                        for job in busy:
                            job.result()
                        if not n:
                            break
                        data = memoryview(buffers[block])[:n]
                        busy = [pool.submit(job, data) for job in jobs]
                        size += n
                        block ^= 1
                        if progress:
                            progress(size)
        if out:
            os.fsync(out.fileno())
    finally:
        if out:
            out.close()
    return Digest(sha.hexdigest(), md.hexdigest() if md else "", size)
