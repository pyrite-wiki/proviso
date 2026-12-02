"""Bounded ZIP reading: refuse zip bombs instead of decompressing them (#58).

Every bulk source that unpacks a ZIP goes through here. Two caps apply:

* per member -- the declared `ZipInfo.file_size` is checked BEFORE a byte is
  decompressed, and the bytes actually produced are counted as they stream, so
  an archive that lies about its sizes is caught too;
* in total -- a `ZipBudget` shared across the members of one archive bounds
  the sum, so many members each under the per-member cap cannot add up to an
  unbounded expansion.

Exceeding either raises `ZipLimitExceeded`, a `ValueError`, which every
caller already turns into an AccessBlocker / refused snapshot. A cap hit is a
refusal to read, never evidence that a record is absent.
"""
from __future__ import annotations

import io
import zipfile

#: Default per-member and total caps for in-memory reads (a member is held in
#: RAM as one `bytes`). Matches the long-standing SAM Exclusions cap.
DEFAULT_MEMBER_CAP = 512 * 1024 * 1024
DEFAULT_TOTAL_CAP = 1024 * 1024 * 1024

_CHUNK = 1024 * 1024


class ZipLimitExceeded(ValueError):
    """A ZIP member (or the archive as a whole) would expand past its cap."""


def _mb(n: int) -> str:
    return f"{n // (1024 * 1024)} MB"


class ZipBudget:
    """Uncompressed-byte allowance shared across the members of one archive."""

    def __init__(self, total_cap: int, *, label: str = "ZIP archive") -> None:
        self.total_cap = int(total_cap)
        self.used = 0
        self.label = label

    def charge(self, n: int, member: str) -> None:
        self.used += n
        if self.used > self.total_cap:
            raise ZipLimitExceeded(
                f"{self.label}: uncompressed total exceeds the {_mb(self.total_cap)} cap "
                f"(while reading {member!r}); refusing a possible zip bomb. "
                "NOT an absence: nothing past the cap was read."
            )


def check_declared(info: zipfile.ZipInfo, *, member_cap: int, label: str) -> None:
    """Refuse a member whose DECLARED uncompressed size is over `member_cap`."""
    if info.file_size > member_cap:
        raise ZipLimitExceeded(
            f"{label}: member {info.filename!r} declares {info.file_size} uncompressed bytes, "
            f"over the {_mb(member_cap)} per-member cap; refusing a possible zip bomb. "
            "NOT an absence: the member was not read."
        )


class _CountingReader(io.RawIOBase):
    """Raw stream over an open ZIP member that counts bytes actually produced."""

    def __init__(self, fh, *, name: str, member_cap: int, budget: ZipBudget | None,
                 label: str) -> None:
        self._fh = fh
        self._name = name
        self._cap = member_cap
        self._budget = budget
        self._label = label
        self.count = 0

    def readable(self) -> bool:
        return True

    def _account(self, n: int) -> None:
        self.count += n
        if self.count > self._cap:
            raise ZipLimitExceeded(
                f"{self._label}: member {self._name!r} expanded past the {_mb(self._cap)} "
                "per-member cap (its declared size was wrong); refusing a possible zip bomb. "
                "NOT an absence: nothing past the cap was read."
            )
        if self._budget is not None:
            self._budget.charge(n, self._name)

    def readinto(self, b) -> int:
        data = self._fh.read(len(b))
        n = len(data)
        if n:
            self._account(n)
            b[:n] = data
        return n

    def close(self) -> None:
        try:
            self._fh.close()
        finally:
            super().close()


def open_member(zf: zipfile.ZipFile, name: str, *, member_cap: int,
                budget: ZipBudget | None = None, label: str = "ZIP archive") -> io.BufferedReader:
    """Open `name` for streaming, refusing past `member_cap` or the shared `budget`."""
    info = zf.getinfo(name)
    check_declared(info, member_cap=member_cap, label=label)
    if budget is not None and budget.used + info.file_size > budget.total_cap:
        raise ZipLimitExceeded(
            f"{label}: members declare more than the {_mb(budget.total_cap)} total uncompressed "
            f"cap (at {name!r}); refusing a possible zip bomb. NOT an absence."
        )
    raw = _CountingReader(zf.open(info), name=name, member_cap=member_cap,
                          budget=budget, label=label)
    return io.BufferedReader(raw, buffer_size=_CHUNK)


def read_member(zf: zipfile.ZipFile, name: str, *, member_cap: int = DEFAULT_MEMBER_CAP,
                budget: ZipBudget | None = None, label: str = "ZIP archive") -> bytes:
    """Read one member fully into memory under the per-member and total caps.

    Chunks are joined once at the end, rather than growing a `bytearray` (with
    its reallocation slack) and then copying all of it again into `bytes`.
    """
    chunks: list[bytes] = []
    with open_member(zf, name, member_cap=member_cap, budget=budget, label=label) as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)
