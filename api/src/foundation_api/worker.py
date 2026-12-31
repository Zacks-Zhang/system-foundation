"""``foundation-worker`` process wrapper around the T08 client mapping saga.

The worker adds no state machine, lease, fencing or reconciliation semantics:
it only drives the real ``foundation_core.identity_saga`` service in a
supervised loop or one-shot mode and prints safe allowlisted JSON lines.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from collections.abc import Sequence

from foundation_core.identity_saga.config import SagaConfig, load_saga_config
from foundation_core.identity_saga.models import SagaError
from foundation_core.identity_saga.service import ClientMappingSagaService


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(
        json.dumps(payload, ensure_ascii=True, sort_keys=True),
        file=sys.stderr if error else sys.stdout,
        flush=True,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foundation-worker",
        description="Foundation worker loop and reconciliation maintenance wrapper.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="claim and execute due client mapping sagas")
    run.add_argument("--worker-id", required=True)
    run.add_argument("--max-sagas", type=int, default=100)
    run.add_argument("--poll-interval-ms", type=int, default=1000)
    run.add_argument("--once", action="store_true")

    reconcile = commands.add_parser("reconcile", help="scan and record client mapping drift")
    reconcile.add_argument("--once", action="store_true", required=True)
    reconcile.add_argument("--worker-id", required=True)
    reconcile.add_argument("--tenant-id")
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    if args.command == "run":
        if not 0 <= args.max_sagas <= 10_000:
            raise SagaError("validation_error", "max_sagas must be between 0 and 10000")
        if not 10 <= args.poll_interval_ms <= 60_000:
            raise SagaError("validation_error", "poll_interval_ms must be between 10 and 60000")


def run_once_report(service: ClientMappingSagaService, *, worker_id: str, max_sagas: int, iteration: int) -> tuple[dict[str, object], bool]:
    report = service.run_once(worker_id=worker_id, max_sagas=max_sagas)
    failed = report.failed > 0 or report.lease_lost > 0
    payload: dict[str, object] = {
        "status": "error" if failed else "ok",
        "operation": "run",
        "iteration": iteration,
        **report.as_dict(),
    }
    return payload, failed


def run_loop(
    config: SagaConfig,
    *,
    worker_id: str,
    max_sagas: int,
    poll_interval_ms: int,
    once: bool,
    stop_event: threading.Event,
) -> int:
    service = ClientMappingSagaService(config)
    iteration = 0
    while True:
        iteration += 1
        payload, failed = run_once_report(
            service, worker_id=worker_id, max_sagas=max_sagas, iteration=iteration
        )
        _emit(payload, error=failed)
        if once:
            return 1 if failed else 0
        if stop_event.is_set():
            return 0
        if stop_event.wait(poll_interval_ms / 1000.0):
            return 0


def reconcile_reports(
    service: ClientMappingSagaService,
    config: SagaConfig,
    *,
    worker_id: str,
    tenant_id: str | None,
) -> tuple[dict[str, object], bool]:
    if tenant_id is not None or len(config.scopes) == 1:
        report = service.reconcile_once(worker_id=worker_id, tenant_id=tenant_id)
        failed = report.state == "FAILED" or report.last_error_code == "lease_lost"
        return {"status": "error" if failed else "ok", "operation": "reconcile", **report.as_dict()}, failed
    reports = [service.reconcile_once(worker_id=worker_id, tenant_id=scope.tenant_id) for scope in config.scopes]
    failed = any(
        report.state == "FAILED" or report.last_error_code == "lease_lost" for report in reports
    )
    return {
        "status": "error" if failed else "ok",
        "operation": "reconcile",
        "reports": [report.as_dict() for report in reports],
    }, failed


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        _validate_args(args)
        config = load_saga_config()
        if args.command == "run":
            stop_event = threading.Event()

            def _stop(signum: int, frame: object) -> None:
                del signum, frame
                stop_event.set()

            signal.signal(signal.SIGINT, _stop)
            signal.signal(signal.SIGTERM, _stop)
            return run_loop(
                config,
                worker_id=args.worker_id,
                max_sagas=args.max_sagas,
                poll_interval_ms=args.poll_interval_ms,
                once=args.once,
                stop_event=stop_event,
            )
        if args.command == "reconcile":
            service = ClientMappingSagaService(config)
            payload, failed = reconcile_reports(
                service, config, worker_id=args.worker_id, tenant_id=args.tenant_id
            )
            _emit(payload, error=failed)
            return 1 if failed else 0
        raise SagaError("configuration_error", "unsupported command")
    except SagaError as error:
        _emit({"status": "error", "error": error.code, "message": str(error)}, error=True)
        return 2 if error.code in {"configuration_error", "validation_error"} else 1
    except Exception:  # noqa: BLE001 - never echo secrets or tracebacks
        _emit({"status": "error", "error": "internal_error"}, error=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
