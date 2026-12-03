from __future__ import annotations


def invoke(raw_bytes: bytes) -> bytes:
    """S05 adapter placeholder. No Policy operation is callable in S05-01."""

    if not isinstance(raw_bytes, bytes):
        raise TypeError("Contract Policy adapter accepts raw UTF-8 bytes only")
    raise NotImplementedError("Contract Policy operations start in S05-02")
