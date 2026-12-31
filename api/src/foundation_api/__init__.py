"""Foundation API and Foundation worker process assembly (T15 identity slice).

The package only exposes the frozen ``POST /v1/foundation/sessions/{session_id}:revoke``
operation and non-Wire operational ``/healthz``/``/readyz`` endpoints. It reuses
the frozen Contract helpers and the T07/T08/T09 internal services without adding
a migration, role, policy engine or public API surface.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
