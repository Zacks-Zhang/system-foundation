from __future__ import annotations

import json
import os

import pytest

from foundation_api import worker
from foundation_core.identity_saga.models import SagaError, SagaState


class StubReport:
    def __init__(self, **values) -> None:
        self.values = values
        self.failed = values.pop("failed", 0)
        self.lease_lost = values.pop("lease_lost", 0)

    def as_dict(self) -> dict[str, object]:
        return {"worker_id": "worker-a", "claimed": 1, **self.values, "failed": self.failed, "lease_lost": self.lease_lost}


class StubService:
    def __init__(self, report=None, error: Exception | None = None) -> None:
        self.report = report
        self.error = error
        self.calls: list[dict[str, object]] = []

    def run_once(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.report

    def reconcile_once(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.report


class StubReconciliationReport:
    def __init__(self, state="COMPLETED", last_error_code=None) -> None:
        self.state = state
        self.last_error_code = last_error_code

    def as_dict(self) -> dict[str, object]:
        return {
            "worker_id": "worker-a",
            "tenant_id": "tenant-a",
            "state": self.state,
            "last_error_code": self.last_error_code,
        }


def test_run_once_report_shapes_safe_payload_and_failure_flag() -> None:
    service = StubService(report=StubReport(completed=1))
    payload, failed = worker.run_once_report(service, worker_id="worker-a", max_sagas=10, iteration=2)
    assert failed is False
    assert payload["status"] == "ok"
    assert payload["operation"] == "run"
    assert payload["iteration"] == 2
    assert payload["worker_id"] == "worker-a"
    assert json.loads(json.dumps(payload))["claimed"] == 1
    assert service.calls == [{"worker_id": "worker-a", "max_sagas": 10}]


def test_run_once_report_marks_failed_and_lease_lost() -> None:
    payload, failed = worker.run_once_report(
        StubService(report=StubReport(failed=1)), worker_id="worker-a", max_sagas=1, iteration=1
    )
    assert failed is True and payload["status"] == "error"
    payload, failed = worker.run_once_report(
        StubService(report=StubReport(lease_lost=1)), worker_id="worker-a", max_sagas=1, iteration=1
    )
    assert failed is True and payload["status"] == "error"


def test_reconcile_reports_single_and_multi_scope() -> None:
    class Config:
        def __init__(self, scopes):
            self.scopes = scopes

    scope = type("Scope", (), {"tenant_id": "tenant-a"})()
    service = StubService(report=StubReconciliationReport())
    payload, failed = worker.reconcile_reports(
        service, Config((scope,)), worker_id="worker-a", tenant_id=None
    )
    assert failed is False
    assert payload["operation"] == "reconcile"
    assert payload["state"] == "COMPLETED"

    service = StubService(report=StubReconciliationReport(state="FAILED"))
    payload, failed = worker.reconcile_reports(
        service, Config((scope,)), worker_id="worker-a", tenant_id="tenant-a"
    )
    assert failed is True
    assert payload["status"] == "error"

    service = StubService(report=StubReconciliationReport(last_error_code="lease_lost"))
    payload, failed = worker.reconcile_reports(
        service, Config((scope, scope)), worker_id="worker-a", tenant_id=None
    )
    assert failed is True
    assert len(payload["reports"]) == 2


def test_validate_args_rejects_out_of_range_values() -> None:
    args = worker._parser().parse_args(
        ["run", "--worker-id", "worker-a", "--max-sagas", "10001", "--poll-interval-ms", "1000"]
    )
    with pytest.raises(SagaError) as error:
        worker._validate_args(args)
    assert error.value.code == "validation_error"
    args = worker._parser().parse_args(
        ["run", "--worker-id", "worker-a", "--max-sagas", "1", "--poll-interval-ms", "1"]
    )
    with pytest.raises(SagaError):
        worker._validate_args(args)


def test_reconcile_requires_once_flag() -> None:
    with pytest.raises(SystemExit) as error:
        worker._parser().parse_args(["reconcile", "--worker-id", "worker-a"])
    assert error.value.code == 2


def test_main_reports_configuration_error_without_traceback(monkeypatch, capsys) -> None:
    for name in list(os.environ):
        if name.startswith("FOUNDATION_"):
            monkeypatch.delenv(name, raising=False)
    exit_code = worker.main(["run", "--worker-id", "worker-a", "--once"])
    captured = capsys.readouterr()
    assert exit_code == 2
    payload = json.loads(captured.err.strip())
    assert payload["status"] == "error"
    assert payload["error"] == "configuration_error"
    assert "Traceback" not in captured.err


def test_saga_state_values_are_not_redefined() -> None:
    assert {state.value for state in SagaState} == {
        "PENDING",
        "RUNNING",
        "COMPENSATING",
        "COMPLETED",
        "ABORTED",
        "FAILED",
    }
