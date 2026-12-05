from __future__ import annotations


def invoke(raw_bytes: bytes) -> bytes:
    """S05 adapter placeholder. The oracle runner dispatches raw UTF-8 bytes directly through the Contract, Python and TypeScript package roots (fourteen cumulative operations through S05-04); this skeleton stays a non-callable route and must not become a second dispatcher or an alias."""

    if not isinstance(raw_bytes, bytes):
        raise TypeError("Contract Policy adapter accepts raw UTF-8 bytes only")
    raise NotImplementedError("Contract Policy adapter is a placeholder; use the package-root dispatcher")
