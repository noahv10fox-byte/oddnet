"""Reorder TCP segments into one byte stream.

A capture can hold a segment twice, out of order, after a retransmission, or
with bytes missing. Detectors need the reassembled bytes, and they need to
know when the stream is incomplete instead of guessing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

MAX_STREAM = 65536
MAX_SEGMENTS = 256


@dataclass
class Reassembly:
    data: bytes = b""
    incomplete: bool = False
    reason: str = ""
    lost_bytes: int = 0
    conflict: bool = False


def reassemble(segments: Sequence[Tuple[int, bytes]], limit: int = MAX_STREAM) -> bytes:
    """Merge (sequence, payload) pairs and return the first contiguous run."""
    return reassemble_ex(segments, limit=limit).data


def reassemble_ex(
    segments: Sequence[Tuple[int, bytes]],
    limit: int = MAX_STREAM,
    base_seq: Optional[int] = None,
    dropped: int = 0,
) -> Reassembly:
    """Merge segments and report gaps, truncation and retransmission conflicts.

    base_seq is the first data sequence (the ISN plus one when a SYN was seen).
    Without it, the lowest observed sequence is the origin.
    """
    if not segments:
        if dropped:
            return Reassembly(incomplete=True, reason="segments", lost_bytes=dropped)
        return Reassembly()
    origin = base_seq if base_seq is not None else segments[0][0]
    deltas: List[Tuple[int, bytes]] = []
    for seq, payload in segments:
        if not payload:
            continue
        delta = seq - origin
        if delta > 0x7FFFFFFF:
            delta -= 0x100000000
        elif delta < -0x80000000:
            delta += 0x100000000
        deltas.append((delta, payload))
    usable: List[Tuple[int, bytes]]
    if base_seq is None and deltas:
        lowest = min(delta for delta, _payload in deltas)
        usable = [(delta - lowest, payload) for delta, payload in deltas]
    else:
        usable = [(delta, payload) for delta, payload in deltas if delta >= 0]
    if not usable:
        return Reassembly(incomplete=True, reason="gap-start", lost_bytes=dropped)

    total = max(delta + len(payload) for delta, payload in usable)
    end = min(limit, total)
    buffer = bytearray(end)
    filled = bytearray(end)
    conflict = False
    for delta, payload in usable:
        if delta >= end:
            continue
        chunk = payload[: end - delta]
        for index, value in enumerate(chunk):
            position = delta + index
            if not filled[position]:
                buffer[position] = value
                filled[position] = 1
            elif buffer[position] != value:
                conflict = True

    contiguous = 0
    while contiguous < end and filled[contiguous]:
        contiguous += 1
    if contiguous < end:
        return Reassembly(
            data=bytes(buffer[:contiguous]),
            incomplete=True,
            reason="gap-start" if contiguous == 0 else "gap",
            lost_bytes=end - contiguous,
            conflict=conflict,
        )
    if total > limit:
        return Reassembly(
            data=bytes(buffer[:limit]),
            incomplete=True,
            reason="limit",
            lost_bytes=total - limit,
            conflict=conflict,
        )
    if dropped:
        return Reassembly(
            data=bytes(buffer),
            incomplete=True,
            reason="segments",
            lost_bytes=dropped,
            conflict=conflict,
        )
    return Reassembly(data=bytes(buffer), conflict=conflict)
