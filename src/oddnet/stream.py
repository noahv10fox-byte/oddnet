"""Reorder TCP segments into one byte stream.

A capture can hold a segment twice, out of order, or after a retransmission.
Detectors need the reassembled bytes, not the per-packet payload, or they miss
a header split over two segments.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

MAX_STREAM = 65536
MAX_SEGMENTS = 256


def reassemble(segments: Sequence[Tuple[int, bytes]], limit: int = MAX_STREAM) -> bytes:
    """Merge (sequence, payload) pairs and return the first contiguous run."""
    usable: List[Tuple[int, bytes]] = []
    if not segments:
        return b""
    first = segments[0][0]
    for seq, payload in segments:
        if not payload:
            continue
        relative = seq - first
        if relative > 0x7FFFFFFF:
            relative -= 0x100000000
        elif relative < -0x80000000:
            relative += 0x100000000
        usable.append((relative, payload))
    if not usable:
        return b""
    base = min(relative for relative, _payload in usable)
    end = min(limit, max(relative - base + len(payload) for relative, payload in usable))
    if end <= 0:
        return b""
    buffer = bytearray(end)
    filled = bytearray(end)
    for relative, payload in usable:
        start = relative - base
        if start >= end:
            continue
        chunk = payload[: end - start]
        buffer[start : start + len(chunk)] = chunk
        filled[start : start + len(chunk)] = b"\x01" * len(chunk)
    last = 0
    while last < end and filled[last]:
        last += 1
    return bytes(buffer[:last])
