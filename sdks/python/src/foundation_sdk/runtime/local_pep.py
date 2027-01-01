"""FS-03 LocalPep: synchronous, no-I/O local policy decision point.

``LocalPep.authorize`` evaluates one ``ActionInvocation`` against a sealed
``VerifiedContext`` and the current immutable ``VerifiedPolicySnapshot``. The
pipeline follows sdk-design section 7.2 and DEC-034 (D-FS03-03/D-FS03-06):

1. material availability and anchored ``effective_now``;
2. first step: invocation vs sealed AuthorizationScope and the current signed
   EffectiveActionDescriptor / ResourceDescriptor (``validate_action_invocation``);
3. context currentness, identity records and session/delegation state;
4. principal selectors (PRINCIPAL_DIGEST, USER_ID, MEMBERSHIP_ID, ORG_UNIT_ID,
   ``module_ids``) resolved from the current signed IdentitySnapshot and the
   action Manifest;
5. signed ``effective_category`` gate: FRESH_SENSITIVE / CRITICAL_APPROVAL fail
   closed with ``fresh_facts_required`` / ``approval_facts_required``;
6. freshness hard boundaries (300/60 second caps, descriptor cap, valid_until,
   scope not_after, future issued_at skew);
7. frozen PolicyBundle expression evaluation with baseline attenuation;
8. current RegistrationSnapshot MANIFEST/WORKLOAD state;
9. Decision assembly with stable reason codes and material facts.

Malformed, tampered, stale, scope-mismatched, widening or unknown-feature
inputs raise :class:`ContractError`; structurally valid policy/capability/fact
refusals return an immutable :class:`Decision` with a stable ``reason_code``.
Fresh facts verification and approval runtime belong to FS-04 / FS-04B and are
explicitly UNCOVERED here.
"""

from __future__ import annotations

import copy
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from foundation_sdk.contract import ContractError, canonicalize
from foundation_sdk.context_envelope import (
    VerifiedAuthorizationScope,
    VerifiedContext,
    _make_verified_authorization_scope,
    validate_action_invocation,
)
from foundation_sdk.identity_context import execution_context_digest
from foundation_sdk.policy import (
    _DecisionEvaluationError,
    _canonical_sorted,
    _check_authorization_scope_relations,
    _effective_authorization_is_attenuated,
    _elapsed_ms,
    _evaluate_decision_expression,
    _instruction_count,
    _normalize_authorization_scope_structure,
    _normalize_type_map,
    _reject_unknown_features,
    _validate_decision_bundle,
)
from foundation_sdk.snapshot import parse_snapshot_time

from .policy_materials import PolicyMaterialSource, VerifiedPolicySnapshot

DECISION_INPUT_SCHEMA = "omni.foundation.local-pep-decision-input.v1"
_DEFAULT_MAX_INSTRUCTIONS = 4096
_DEFAULT_MAX_DURATION_MS = 50.0
_CATEGORY_CAP_MS = {"LOCAL_READ": 300_000, "LOCAL_WRITE": 60_000}
_FUTURE_SKEW_MS = 5_000
_FRESH_CATEGORIES = {"FRESH_SENSITIVE": "fresh_facts_required", "CRITICAL_APPROVAL": "approval_facts_required"}
_INPUT_FIELDS = frozenset(
    {
        "schema",
        "bundle",
        "type_map",
        "environment",
        "workload_id",
        "registration_snapshot",
        "effective_now",
        "authorization_baseline",
        "max_instructions",
        "max_duration_ms",
        "freshness",
    }
)
_ENVIRONMENT_FIELDS = frozenset(
    {"tenant", "caller", "actor", "request", "resource_attribute", "org_units"}
)
_FRESHNESS_FIELDS = frozenset(
    {
        "attestation_issued_at",
        "attestation_max_stale_ms",
        "bundle_max_stale_ms",
        "descriptor_effective_max_stale_ms",
        "valid_until",
        "scope_not_after",
    }
)
_VALID_UNTIL_FIELDS = frozenset({"attestation", "bundle", "trust", "identity"})
_TIME_FORMAT = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII
)


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _time(value: Any, label: str) -> str:
    if not isinstance(value, str) or _TIME_FORMAT.fullmatch(value) is None:
        raise _invalid(f"{label} must use YYYY-MM-DDTHH:mm:ss.sssZ")
    parse_snapshot_time(value, label)
    return value


def _nonnegative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _invalid(f"{label} must be a non-negative integer")
    return value


def _delta_ms(later: str, earlier: str) -> int:
    later_time = parse_snapshot_time(later, "later")
    earlier_time = parse_snapshot_time(earlier, "earlier")
    delta = later_time - earlier_time
    return (delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds) // 1000


def _within(not_before: Any, expires_at: Any, effective_now: str) -> bool:
    return (not_before is None or not_before <= effective_now) and (
        expires_at is None or effective_now < expires_at
    )


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return copy.deepcopy(value)


def _utf8_sorted(values: Sequence[str]) -> list[str]:
    return sorted(values, key=lambda item: item.encode("utf-8"))


# --------------------------------------------------------------------------- #
# Language-neutral evaluator (shared by LocalPep and conformance vectors)
# --------------------------------------------------------------------------- #
def _validate_input(input_value: Any) -> dict[str, Any]:
    if not isinstance(input_value, Mapping) or set(input_value) != _INPUT_FIELDS:
        raise _invalid("local PEP decision input must be the closed schema object")
    if input_value["schema"] != DECISION_INPUT_SCHEMA:
        raise _invalid("local PEP decision input schema is not recognised")
    environment = input_value["environment"]
    if not isinstance(environment, Mapping) or set(environment) != _ENVIRONMENT_FIELDS:
        raise _invalid("environment must be the closed decision environment object")
    actor = environment["actor"]
    if not isinstance(actor, Mapping):
        raise _invalid("environment.actor must be an object")
    for field in ("user_id", "principal_digest", "membership_id", "membership_active", "org_unit_ids"):
        if field not in actor:
            raise _invalid(f"environment.actor is missing {field}")
    if actor["user_id"] is not None and not isinstance(actor["user_id"], str):
        raise _invalid("environment.actor.user_id must be a string or null")
    if not isinstance(actor["membership_active"], bool):
        raise _invalid("environment.actor.membership_active must be boolean")
    if not isinstance(actor["org_unit_ids"], list) or any(
        not isinstance(item, str) for item in actor["org_unit_ids"]
    ):
        raise _invalid("environment.actor.org_unit_ids must be a string array")
    for field in ("principal_digest", "membership_id"):
        if actor[field] is not None and not isinstance(actor[field], str):
            raise _invalid(f"environment.actor.{field} must be a string or null")
    tenant = environment["tenant"]
    if tenant is not None and (
        not isinstance(tenant, Mapping) or not isinstance(tenant.get("tenant_id"), str)
    ):
        raise _invalid("environment.tenant must be null or carry tenant_id")
    caller = environment["caller"]
    if not isinstance(caller, Mapping) or not isinstance(caller.get("caller_id"), str):
        raise _invalid("environment.caller must carry caller_id")
    request = environment["request"]
    if not isinstance(request, Mapping) or not isinstance(request.get("action"), str) or not isinstance(
        request.get("resource_type"), str
    ):
        raise _invalid("environment.request must carry action and resource_type")
    attributes = environment["resource_attribute"]
    if not isinstance(attributes, Mapping):
        raise _invalid("environment.resource_attribute must be a map")
    for item in attributes.values():
        scalar = item is None or isinstance(item, (str, int, float, bool))
        string_set = isinstance(item, list) and all(isinstance(part, str) for part in item)
        if not (scalar or string_set):
            raise _invalid("environment.resource_attribute values must be JSON scalars or string arrays")
    org_units = environment["org_units"]
    if not isinstance(org_units, list):
        raise _invalid("environment.org_units must be an array")
    for unit in org_units:
        if not isinstance(unit, Mapping):
            raise _invalid("environment.org_units entries must be OrgUnitRecord objects")
        for field in ("tenant_id", "org_unit_id", "state", "not_before"):
            if not isinstance(unit.get(field), str):
                raise _invalid(f"environment.org_units entry is missing {field}")
        if not isinstance(unit.get("valid_until", unit.get("expires_at")), str):
            raise _invalid("environment.org_units entry is missing valid_until")
    freshness = input_value["freshness"]
    if not isinstance(freshness, Mapping) or set(freshness) != _FRESHNESS_FIELDS:
        raise _invalid("freshness must be the closed freshness boundary object")
    valid_until = freshness["valid_until"]
    if not isinstance(valid_until, Mapping) or set(valid_until) != _VALID_UNTIL_FIELDS:
        raise _invalid("freshness.valid_until must carry exactly the four material windows")
    return dict(input_value)


def _selector_matches(
    selector: Mapping[str, Any] | None,
    environment: Mapping[str, Any],
    effective_now: str,
) -> bool:
    if selector is None:
        return True
    kind = selector["kind"]
    value = selector["value"]
    actor = environment["actor"]
    if kind == "USER_ID":
        return actor["user_id"] == value
    if kind == "PRINCIPAL_DIGEST":
        return actor["principal_digest"] is not None and actor["principal_digest"] == value
    if kind == "MEMBERSHIP_ID":
        return (
            actor["membership_active"] is True
            and actor["membership_id"] is not None
            and actor["membership_id"] == value
        )
    if kind == "ORG_UNIT_ID":
        if actor["membership_active"] is not True:
            return False
        if value not in actor["org_unit_ids"]:
            return False
        tenant = environment["tenant"]
        if tenant is None:
            return False
        for unit in environment["org_units"]:
            if (
                unit["org_unit_id"] == value
                and unit["tenant_id"] == tenant["tenant_id"]
                and unit["state"] == "ACTIVE"
            ):
                expires = unit.get("valid_until", unit.get("expires_at"))
                if unit["not_before"] <= effective_now < expires:
                    return True
        return False
    return False


def _rule_applies(
    rule: Mapping[str, Any],
    environment: Mapping[str, Any],
    effective_now: str,
    module_id: str | None,
) -> bool:
    request = environment["request"]
    if request["action"] not in rule["actions"]:
        return False
    if request["resource_type"] not in rule["resource_types"]:
        return False
    if rule["module_ids"]:
        if module_id is None or module_id not in rule["module_ids"]:
            return False
    if not _within(rule["not_before"], rule["expires_at"], effective_now):
        return False
    return _selector_matches(rule["principal_selector"], environment, effective_now)


def _evaluate_rules(
    rules: Sequence[Mapping[str, Any]],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
    effective_now: str,
    module_id: str | None,
    max_instructions: int,
    max_duration_ms: float,
    *,
    clock: Callable[[], float],
) -> tuple[list[Any], str | None]:
    applicable = [
        rule for rule in rules if _rule_applies(rule, environment, effective_now, module_id)
    ]
    started = clock()
    matched: list[Any] = []
    first_error: str | None = None
    instructions = 0
    for rule in applicable:
        conditions = rule["conditions"]
        if conditions is None:
            matched.append(rule)
        else:
            instructions += _instruction_count(conditions)
            if instructions > max_instructions:
                return matched, "evaluation instruction budget exceeded"
            try:
                if _evaluate_decision_expression(conditions, environment, type_map):
                    matched.append(rule)
            except _DecisionEvaluationError as error:
                if first_error is None:
                    first_error = str(error)
        if _elapsed_ms(started, clock) > max_duration_ms:
            return matched, "evaluation duration budget exceeded"
    if _elapsed_ms(started, clock) > max_duration_ms:
        first_error = "evaluation duration budget exceeded"
    return matched, first_error


def _registration_state(
    registration: Any, *, workload_id: str, manifest_digest_value: str
) -> tuple[bool, str | None]:
    """Return (active, manifest_module_id) from the current RegistrationSnapshot."""

    if not isinstance(registration, Mapping):
        raise _invalid("registration_snapshot must be an object", "integrity_error")
    entries = registration.get("entries")
    if not isinstance(entries, list):
        raise _invalid("registration_snapshot.entries must be an array", "integrity_error")
    expected_manifest_id = "manifest-" + manifest_digest_value[7:]
    manifest_entry: Mapping[str, Any] | None = None
    workload_entry: Mapping[str, Any] | None = None
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise _invalid("registration_snapshot entries must be objects", "integrity_error")
        if entry.get("subject_type") == "MANIFEST" and entry.get("subject_digest") == manifest_digest_value:
            if manifest_entry is not None:
                raise _invalid("registration_snapshot contains duplicate Manifest entries", "integrity_error")
            manifest_entry = entry
        if entry.get("subject_type") == "WORKLOAD" and entry.get("subject_id") == workload_id:
            if workload_entry is not None:
                raise _invalid("registration_snapshot contains duplicate WORKLOAD entries", "integrity_error")
            workload_entry = entry
    if (
        manifest_entry is None
        or manifest_entry.get("subject_id") != expected_manifest_id
        or manifest_entry.get("state") != "ACTIVE"
        or not isinstance(manifest_entry.get("descriptor"), Mapping)
        or manifest_entry["descriptor"].get("manifest_digest") != manifest_digest_value
    ):
        return False, None
    module_id = manifest_entry["descriptor"].get("module_id")
    workload_active = (
        workload_entry is not None
        and workload_entry.get("state") == "ACTIVE"
        and isinstance(workload_entry.get("descriptor"), Mapping)
        and workload_entry["descriptor"].get("workload_id") == workload_id
    )
    if not workload_active:
        return False, module_id if isinstance(module_id, str) else None
    return True, module_id if isinstance(module_id, str) else None


def evaluate_local_pep_decision(
    input_value: Mapping[str, Any],
    *,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Evaluate the language-neutral LocalPep decision input.

    Deterministic across Python, sdk-core and Node: identical inputs yield the
    identical decision projection or the identical stable ContractError code.
    """

    clock = time.monotonic if clock is None else clock
    data = _validate_input(input_value)
    bundle_value = data["bundle"]
    if not isinstance(bundle_value, Mapping):
        raise _invalid("bundle must be a PolicyBundle object")
    environment = dict(data["environment"])
    effective_now = _time(data["effective_now"], "effective_now")
    type_map = _normalize_type_map(data["type_map"])
    workload_id = data["workload_id"]
    if not isinstance(workload_id, str):
        raise _invalid("workload_id must be a string")
    registration = data["registration_snapshot"]
    max_instructions = data["max_instructions"]
    if isinstance(max_instructions, bool) or not isinstance(max_instructions, int) or not 1 <= max_instructions <= 4096:
        raise _invalid("max_instructions must be an integer in 1..4096")
    max_duration_ms = data["max_duration_ms"]
    if (
        isinstance(max_duration_ms, bool)
        or not isinstance(max_duration_ms, (int, float))
        or not 0 < float(max_duration_ms) <= 100.0
    ):
        raise _invalid("max_duration_ms must be a finite number in (0, 100]")

    freshness = data["freshness"]
    for label in ("attestation_max_stale_ms", "bundle_max_stale_ms", "descriptor_effective_max_stale_ms"):
        _nonnegative_int(freshness[label], label)
    issued_at = _time(freshness["attestation_issued_at"], "freshness.attestation_issued_at")
    valid_until = {
        key: _time(freshness["valid_until"][key], f"freshness.valid_until.{key}")
        for key in _VALID_UNTIL_FIELDS
    }
    if freshness["scope_not_after"] is not None:
        _time(freshness["scope_not_after"], "freshness.scope_not_after")

    _reject_unknown_features(bundle_value["required_features"], "bundle required_features")
    for rule in bundle_value["rules"]:
        _reject_unknown_features(rule["required_features"], "rule required_features")
        if rule["data_scope"] is not None:
            _reject_unknown_features(
                rule["data_scope"]["required_features"], "DataScope required_features"
            )
    baseline_value = data["authorization_baseline"]
    if baseline_value is not None and baseline_value["data_scope"] is not None:
        _reject_unknown_features(
            baseline_value["data_scope"]["required_features"],
            "authorization baseline DataScope required_features",
        )
    baseline = (
        None
        if baseline_value is None
        else _normalize_authorization_scope_structure(baseline_value, None, clock=clock)
    )
    request_action = environment["request"]["action"]
    bundle = _validate_decision_bundle(bundle_value, type_map, request_action, clock=clock)
    if baseline is not None:
        _check_authorization_scope_relations(baseline)
    for rule in bundle["rules"]:
        if rule["data_scope"] is not None and rule["data_scope"]["policy_revision"] != bundle["policy_revision"]:
            raise _invalid(
                "rule DataScope policy_revision differs from the bundle revision", "revision_conflict"
            )
    if not bundle["not_before"] <= effective_now < bundle["valid_until"]:
        raise ContractError("snapshot_stale", "effective_now is outside the bundle material window")

    target = next(
        descriptor
        for descriptor in bundle["effective_actions"]
        if descriptor["action"] == request_action
    )
    effective_category = target["effective_category"]
    approval_required = effective_category == "CRITICAL_APPROVAL"
    freshness_valid_until = min(valid_until.values())

    if effective_category in _FRESH_CATEGORIES:
        bound = min(
            freshness["attestation_max_stale_ms"],
            freshness["bundle_max_stale_ms"],
            freshness["descriptor_effective_max_stale_ms"],
            0,
        )
        return {
            "decision": "DENY",
            "effective_category": effective_category,
            "approval_required": approval_required,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": [],
            "reason_code": _FRESH_CATEGORIES[effective_category],
            "freshness_bound_ms": bound,
            "valid_until": freshness_valid_until,
            "effective_deadline": None,
        }

    if effective_category == "PUBLIC_NONSECURITY":
        bound = min(freshness["attestation_max_stale_ms"], freshness["bundle_max_stale_ms"])
    else:
        category_cap = _CATEGORY_CAP_MS[effective_category]
        bound = min(
            freshness["attestation_max_stale_ms"],
            freshness["bundle_max_stale_ms"],
            freshness["descriptor_effective_max_stale_ms"],
            category_cap,
        )
    if _delta_ms(effective_now, issued_at) < -_FUTURE_SKEW_MS:
        raise ContractError("snapshot_stale", "attestation issued_at is in the future")
    age_ms = max(0, _delta_ms(effective_now, issued_at))
    if effective_category != "PUBLIC_NONSECURITY" and age_ms >= bound:
        raise ContractError("snapshot_stale", "material age reached the effective freshness bound")
    for label, window_end in valid_until.items():
        if effective_now >= window_end:
            raise ContractError("snapshot_stale", f"effective_now reached the {label} valid_until")
    scope_not_after = freshness["scope_not_after"]
    if scope_not_after is not None and effective_now >= scope_not_after:
        raise ContractError("snapshot_stale", "effective_now reached the scope not_after")

    active, module_id = _registration_state(
        registration, workload_id=workload_id, manifest_digest_value=target["manifest_digest"]
    )

    matched, evaluation_error = _evaluate_rules(
        bundle["rules"],
        environment,
        type_map,
        effective_now,
        module_id,
        max_instructions,
        float(max_duration_ms),
        clock=clock,
    )
    if baseline is not None:
        for rule in matched:
            if rule["effect"] != "ALLOW":
                continue
            if not _effective_authorization_is_attenuated(baseline, rule, bundle, environment):
                raise ContractError("forbidden", "effective authorization widens the authorization baseline")

    def result(
        decision: str,
        matched_rule_ids: list[str],
        data_scopes: list[Mapping[str, Any]],
        field_projection: Mapping[str, Any] | None,
        reason_code: str | None,
        effective_deadline: str | None,
    ) -> dict[str, Any]:
        return {
            "decision": decision,
            "effective_category": effective_category,
            "approval_required": approval_required,
            "data_scopes": [copy.deepcopy(dict(scope)) for scope in data_scopes],
            "field_projection": None if field_projection is None else copy.deepcopy(dict(field_projection)),
            "matched_rule_ids": list(matched_rule_ids),
            "reason_code": reason_code,
            "freshness_bound_ms": bound,
            "valid_until": freshness_valid_until,
            "effective_deadline": effective_deadline,
        }

    if evaluation_error is not None:
        return result("DENY", [], [], None, "runtime_evaluation_error", None)
    if not active:
        return result("DENY", [], [], None, "registration_not_active", None)

    allow_rules = [rule for rule in matched if rule["effect"] == "ALLOW"]
    data_scopes: list[Mapping[str, Any]] = []
    seen_scopes: set[bytes] = set()
    for rule in allow_rules:
        scope = rule["data_scope"]
        if scope is None:
            continue
        key = canonicalize(scope)
        if key not in seen_scopes:
            seen_scopes.add(key)
            data_scopes.append(scope)
    data_scopes = _canonical_sorted(data_scopes)
    projections = [rule["field_projection"] for rule in allow_rules if rule["field_projection"] is not None]
    if not projections:
        field_projection: Mapping[str, Any] | None = None
    else:
        fields = set(projections[0]["fields"])
        for projection in projections[1:]:
            fields &= set(projection["fields"])
        field_projection = {"fields": _canonical_sorted(fields)}
    matched_rule_ids = _utf8_sorted({rule["rule_id"] for rule in matched})
    effects = {rule["effect"] for rule in matched}
    if "DENY" in effects:
        decision = "DENY"
    elif "APPROVAL_REQUIRED" in effects:
        decision = "APPROVAL_REQUIRED"
    elif "ALLOW" in effects:
        decision = "APPROVAL_REQUIRED" if approval_required else "ALLOW"
    else:
        decision = "DENY"
    if decision == "ALLOW":
        reason_code: str | None = None
        candidates = [bundle["valid_until"], valid_until["attestation"]]
        if scope_not_after is not None:
            candidates.append(scope_not_after)
        for rule in allow_rules:
            if rule["expires_at"] is not None:
                candidates.append(rule["expires_at"])
        effective_deadline: str | None = min(candidates)
    elif decision == "APPROVAL_REQUIRED":
        reason_code = "approval_required"
        effective_deadline = None
    else:
        reason_code = "policy_denied"
        effective_deadline = None
    return result(decision, matched_rule_ids, data_scopes, field_projection, reason_code, effective_deadline)


# --------------------------------------------------------------------------- #
# LocalPep and Decision
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class Decision:
    """Immutable local decision projection with safe material and constraint facts."""

    decision: str
    effective_category: str
    approval_required: bool
    data_scopes: tuple[Mapping[str, Any], ...]
    field_projection: Mapping[str, Any] | None
    matched_rule_ids: tuple[str, ...]
    reason_code: str | None
    materials: Mapping[str, Any]
    grant_binding: None
    permit_binding: None
    effective_deadline: datetime | None
    constraints: Mapping[str, Any]

    def to_mapping(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "effective_category": self.effective_category,
            "approval_required": self.approval_required,
            "data_scopes": [_thaw(scope) for scope in self.data_scopes],
            "field_projection": None if self.field_projection is None else _thaw(self.field_projection),
            "matched_rule_ids": list(self.matched_rule_ids),
            "reason_code": self.reason_code,
            "materials": _thaw(self.materials),
            "grant_binding": self.grant_binding,
            "permit_binding": self.permit_binding,
            "effective_deadline": (
                None
                if self.effective_deadline is None
                else self.effective_deadline.astimezone(timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%S.")
                + f"{self.effective_deadline.microsecond // 1000:03d}Z"
            ),
            "constraints": _thaw(self.constraints),
        }


def _canonical_time(value: datetime) -> str:
    aware = value.astimezone(timezone.utc)
    return aware.strftime("%Y-%m-%dT%H:%M:%S.") + f"{aware.microsecond // 1000:03d}Z"


def _context_identity(context: VerifiedContext) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    actor = context.actor.value
    principal = actor["principal"]
    execution = actor["execution"]
    if execution_context_digest(execution) != actor["execution_context_digest"]:
        raise _invalid("ActorContext execution_context_digest mismatch", "integrity_error")
    return actor, principal, execution


def _require_identity_record(
    snapshot: VerifiedPolicySnapshot,
    kind: str,
    key: str,
    *,
    effective_now: str,
    label: str,
) -> dict[str, Any]:
    record = snapshot.identity_record(kind, key)
    if record is None:
        raise ContractError("forbidden", f"{label} is absent from the current IdentitySnapshot")
    if record["state"] != "ACTIVE":
        raise ContractError("forbidden", f"{label} is not ACTIVE")
    if not record["not_before"] <= effective_now < record["valid_until"]:
        raise ContractError("forbidden", f"{label} is outside its validity window")
    return record


def _check_context_currentness(
    snapshot: VerifiedPolicySnapshot,
    *,
    principal: Mapping[str, Any],
    execution: Mapping[str, Any],
    effective_now: str,
    effective_now_dt: datetime,
) -> tuple[bool, dict[str, Any] | None]:
    head = snapshot.head
    if str(execution["identity_revision"]) != str(head["identity_revision"]) or str(
        execution["identity_epoch"]
    ) != str(head["identity_epoch"]):
        raise ContractError(
            "context_mismatch",
            "VerifiedContext identity revision/epoch differs from the current snapshot head",
        )
    identity = snapshot.identity_snapshot
    tenant_id = principal["tenant_id"]
    caller_id = principal["caller_id"]
    scope_tenant = identity["scope"]["tenant_id"]
    if scope_tenant is not None and scope_tenant != tenant_id:
        raise ContractError("context_mismatch", "principal tenant differs from the snapshot scope")
    actor_kind = principal["actor_kind"]
    end_user = principal["end_user"]
    if actor_kind == "CALLER_ONLY":
        if end_user is not None or execution["assertion_reference"] is not None:
            raise ContractError("context_mismatch", "CALLER_ONLY principal must not carry an end user or assertion")
    else:
        if end_user is None or execution["assertion_reference"] is None:
            raise ContractError("context_mismatch", "END_USER principal requires an end user and assertion reference")
    _require_identity_record(snapshot, "callers", caller_id, effective_now=effective_now, label="caller")
    mapping_id = principal["client"]["mapping_id"]
    mapping = _require_identity_record(
        snapshot, "clients", mapping_id, effective_now=effective_now, label="client mapping"
    )
    if mapping["caller_id"] != caller_id or mapping["client_id"] != principal["client"]["client_id"]:
        raise ContractError("context_mismatch", "client mapping record differs from the principal")
    membership_active = False
    if end_user is not None:
        user = _require_identity_record(
            snapshot, "users", end_user["user_id"], effective_now=effective_now, label="user"
        )
        _ = user
        membership = snapshot.identity_record("memberships", end_user["membership_id"])
        if membership is not None:
            window_ok = membership["not_before"] <= effective_now < membership["valid_until"]
            if membership["state"] == "ACTIVE" and window_ok:
                if membership["user_id"] != end_user["user_id"]:
                    raise ContractError("context_mismatch", "membership record user_id differs from the principal")
                if not set(end_user["org_unit_ids"]) <= set(membership["org_unit_ids"]):
                    raise ContractError(
                        "context_mismatch", "principal org_unit_ids exceed the membership record"
                    )
                membership_active = True
    session = execution["session"]
    if session is not None:
        record = snapshot.identity_record("sessions", session["session_id"])
        if record is None or record["state"] != "ACTIVE":
            raise ContractError("forbidden", "session record is absent or not ACTIVE")
        if (
            record["session_epoch"] != session["session_epoch"]
            or record["revision"] != session["session_revision"]
            or not record["not_before"] <= effective_now < record["valid_until"]
        ):
            raise ContractError("context_mismatch", "session record differs from the execution context")
        if end_user is None or record["user_id"] != end_user["user_id"] or record["caller_id"] != caller_id:
            raise ContractError("context_mismatch", "session record is bound to another principal")
    delegation = execution["delegation"]
    if delegation is not None:
        for ref in delegation["chain_refs"]:
            record = snapshot.identity_record("delegations", ref["delegation_id"])
            if record is None or record["state"] != "ACTIVE":
                raise ContractError("forbidden", "delegation record is absent or not ACTIVE")
            if (
                record["revision"] != ref["delegation_revision"]
                or not record["not_before"] <= effective_now < record["valid_until"]
            ):
                raise ContractError("context_mismatch", "delegation record differs from the execution context")
        leaf = snapshot.identity_record("delegations", delegation["chain_refs"][-1]["delegation_id"])
        if leaf is None or leaf["chain_digest"] != delegation["chain_digest"]:
            raise ContractError("context_mismatch", "delegation chain digest differs from current records")
    return membership_active, end_user


def _seal_derived_scope(derived_scope: Mapping[str, Any]) -> VerifiedAuthorizationScope:
    canonical = canonicalize(derived_scope)
    from foundation_sdk.snapshot import domain_separated_digest

    digest = domain_separated_digest("omni.foundation.authorization-scope.v1", derived_scope)
    from foundation_sdk.context_envelope import ContextMaterial

    return _make_verified_authorization_scope(
        material=ContextMaterial(copy.deepcopy(dict(derived_scope)), canonical, digest),
        raw_envelope_digest=digest,
    )


class LocalPep:
    """Synchronous, no-I/O local policy decision point."""

    def __init__(self, material_source: PolicyMaterialSource) -> None:
        if not isinstance(material_source, PolicyMaterialSource):
            raise _invalid("LocalPep requires a PolicyMaterialSource")
        self._source = material_source

    def authorize(
        self,
        context: VerifiedContext,
        invocation: Any,
        fresh_facts: Any = None,
    ) -> Decision:
        return self._authorize(context, invocation, fresh_facts, approval_operation=None)

    def authorize_approval_request(
        self,
        context: VerifiedContext,
        approval_operation: Any,
        invocation: Any,
        fresh_facts: Any = None,
    ) -> Decision:
        return self._authorize(
            context, invocation, fresh_facts, approval_operation=approval_operation
        )

    # ---- pipeline --------------------------------------------------------- #
    def _authorize(
        self,
        context: VerifiedContext,
        invocation: Any,
        fresh_facts: Any,
        *,
        approval_operation: Any,
    ) -> Decision:
        if fresh_facts is not None:
            raise _invalid(
                "FS-03 does not verify fresh facts; VerifiedFreshFacts is provided by FS-04"
            )
        if not isinstance(context, VerifiedContext):
            raise _invalid("context must be a VerifiedContext produced by verify_context_envelope")
        snapshot = self._source.current()
        if snapshot is None:
            raise ContractError("snapshot_stale", "no current verified policy snapshot is published")
        effective_now_dt = self._source.effective_now()
        effective_now = _canonical_time(effective_now_dt)

        # First step (sdk-design 7.2 step 1 / 2.1.1): compare the actual
        # ActionInvocation against the sealed scope and the current signed
        # descriptors before any context currentness or time-window check.
        if not isinstance(invocation, Mapping):
            raise _invalid("invocation must be an ActionInvocation object")
        scope_object = context.scope
        scope_value = scope_object.value
        comparison_scope_object = scope_object
        comparison_scope = scope_value
        approval_request_descriptor: dict[str, Any] | None = None
        if approval_operation is not None:
            actor_context, principal, execution = _context_identity(context)
            comparison_scope_object, comparison_scope, approval_request_descriptor = self._derive_approval_scope(
                snapshot,
                context=context,
                principal=principal,
                execution=execution,
                approval_operation=approval_operation,
                scope_value=scope_value,
            )
        action = invocation.get("action")
        descriptor = snapshot.effective_action(action) if isinstance(action, str) else None
        if descriptor is None:
            raise ContractError("integrity_error", "request action has no EffectiveActionDescriptor")
        resource_descriptor = snapshot.resource_descriptor_for_action(action)
        if resource_descriptor is None:
            raise ContractError("integrity_error", "action has no signed ResourceDescriptor")
        declared_fields = [attribute["name"] for attribute in resource_descriptor["attributes"]]
        selector = comparison_scope["resource"]["selector"]
        expected_instance = (
            selector["resource_instance_digest"] if selector["kind"] == "INSTANCE" else None
        )
        validate_action_invocation(
            invocation,
            expected_scope=comparison_scope_object,
            effective_action=descriptor,
            resource_descriptor=resource_descriptor,
            declared_fields=declared_fields,
            expected_resource_instance_digest=expected_instance,
        )

        if effective_now >= _canonical_time(context.expires_at):
            raise ContractError("snapshot_stale", "VerifiedContext has expired at effective_now")
        if effective_now >= scope_value["not_after"]:
            raise ContractError("snapshot_stale", "effective_now reached the AuthorizationScope not_after")
        actor_context, principal, execution = _context_identity(context)
        membership_active, end_user = _check_context_currentness(
            snapshot,
            principal=principal,
            execution=execution,
            effective_now=effective_now,
            effective_now_dt=effective_now_dt,
        )

        manifest_entry = snapshot.manifest_entry(descriptor["manifest_digest"])
        if manifest_entry is None or manifest_entry["state"] != "ACTIVE":
            return self._decision(
                snapshot,
                responsibility_decision="DENY",
                effective_category=descriptor["effective_category"],
                approval_required=descriptor["effective_category"] == "CRITICAL_APPROVAL",
                data_scopes=(),
                field_projection=None,
                matched_rule_ids=(),
                reason_code="registration_not_active",
                freshness_bound_ms=None,
                valid_until=None,
                effective_deadline=None,
            )
        activation_descriptor = approval_request_descriptor if approval_request_descriptor is not None else descriptor
        registration = snapshot.registration_snapshot
        workload_id = registration["coverage"]["requesting_workload_id"]
        environment = {
            "tenant": {"tenant_id": principal["tenant_id"]},
            "caller": {"caller_id": principal["caller_id"]},
            "actor": {
                "user_id": end_user["user_id"] if end_user is not None else None,
                "membership_active": membership_active,
                "org_unit_ids": list(end_user["org_unit_ids"]) if end_user is not None else [],
                "principal_digest": actor_context["principal_digest"],
                "membership_id": end_user["membership_id"] if end_user is not None else None,
            },
            "request": {
                "action": comparison_scope["action"],
                "resource_type": comparison_scope["resource"]["resource_type"],
            },
            "resource_attribute": copy.deepcopy(invocation["resource_facts"]["attributes"]),
            "org_units": list(snapshot.org_unit_records()),
        }
        freshness = {
            "attestation_issued_at": _canonical_time(snapshot.issued_at),
            "attestation_max_stale_ms": snapshot.max_stale_ms,
            "bundle_max_stale_ms": snapshot.max_stale_ms,
            "descriptor_effective_max_stale_ms": activation_descriptor["effective_max_stale_ms"],
            "valid_until": {
                "attestation": _canonical_time(snapshot.valid_until),
                "bundle": _canonical_time(snapshot.valid_until),
                "trust": _canonical_time(snapshot.valid_until),
                "identity": _canonical_time(snapshot.valid_until),
            },
            "scope_not_after": comparison_scope["not_after"],
        }
        projection = evaluate_local_pep_decision(
            {
                "schema": DECISION_INPUT_SCHEMA,
                "bundle": snapshot.policy_bundle,
                "type_map": snapshot.resource_attribute_type_map(),
                "environment": environment,
                "workload_id": workload_id,
                "registration_snapshot": registration,
                "effective_now": effective_now,
                "authorization_baseline": copy.deepcopy(comparison_scope),
                "max_instructions": _DEFAULT_MAX_INSTRUCTIONS,
                "max_duration_ms": _DEFAULT_MAX_DURATION_MS,
                "freshness": freshness,
            }
        )
        if (
            approval_operation is not None
            and projection["reason_code"] == "fresh_facts_required"
        ):
            projection = dict(projection)
            projection["reason_code"] = "approval_facts_required"
        deadline_value = projection["effective_deadline"]
        effective_deadline = (
            None if deadline_value is None else parse_snapshot_time(deadline_value, "effective_deadline")
        )
        return self._decision(
            snapshot,
            responsibility_decision=projection["decision"],
            effective_category=projection["effective_category"],
            approval_required=projection["approval_required"],
            data_scopes=tuple(_freeze(scope) for scope in projection["data_scopes"]),
            field_projection=(
                None if projection["field_projection"] is None else _freeze(projection["field_projection"])
            ),
            matched_rule_ids=tuple(projection["matched_rule_ids"]),
            reason_code=projection["reason_code"],
            freshness_bound_ms=projection["freshness_bound_ms"],
            valid_until=projection["valid_until"],
            effective_deadline=effective_deadline,
        )

    def _derive_approval_scope(
        self,
        snapshot: VerifiedPolicySnapshot,
        *,
        context: VerifiedContext,
        principal: Mapping[str, Any],
        execution: Mapping[str, Any],
        approval_operation: Any,
        scope_value: Mapping[str, Any],
    ) -> tuple[VerifiedAuthorizationScope, dict[str, Any], dict[str, Any]]:
        from foundation_sdk.fence_approval import (
            approval_operation_digest,
            derive_approval_request_scope,
        )

        target_action = scope_value["action"]
        target_descriptor = snapshot.effective_action(target_action)
        if target_descriptor is None:
            raise ContractError("integrity_error", "approval target has no EffectiveActionDescriptor")
        if target_descriptor["effective_category"] != "CRITICAL_APPROVAL":
            raise _invalid("authorize_approval_request requires a CRITICAL_APPROVAL target",
                           "forbidden")
        request_action = target_descriptor["approval_request_action"]
        request_descriptor = snapshot.effective_action(request_action) if isinstance(request_action, str) else None
        if request_descriptor is None:
            raise ContractError("integrity_error", "approval request action has no EffectiveActionDescriptor")
        approval_operation_digest(approval_operation)
        if not isinstance(approval_operation, Mapping):
            raise _invalid("approval_operation must be an ApprovalOperation object")
        if approval_operation["authorization_scope"] != scope_value:
            raise ContractError(
                "context_mismatch", "ApprovalOperation authorization_scope differs from the target scope"
            )
        if approval_operation["principal_digest"] != context.actor.value["principal_digest"] or (
            approval_operation["execution_context_digest"] != context.actor.value["execution_context_digest"]
        ):
            raise ContractError("context_mismatch", "ApprovalOperation principal or execution digest mismatch")
        if approval_operation["tenant_id"] != principal["tenant_id"] or approval_operation["caller_id"] != (
            principal["caller_id"]
        ):
            raise ContractError("context_mismatch", "ApprovalOperation tenant or caller mismatch")
        derived, digest = derive_approval_request_scope(
            target_scope=copy.deepcopy(dict(scope_value)),
            target_effective_action=target_descriptor,
            approval_request_effective_action=request_descriptor,
            approval_operation=approval_operation,
            case_deadline=scope_value["not_after"],
        )
        sealed = _seal_derived_scope(derived)
        if sealed.digest != digest:
            raise ContractError("integrity_error", "derived approval request scope digest mismatch")
        return sealed, derived, request_descriptor

    def _decision(
        self,
        snapshot: VerifiedPolicySnapshot,
        *,
        responsibility_decision: str,
        effective_category: str,
        approval_required: bool,
        data_scopes: Sequence[Mapping[str, Any]],
        field_projection: Mapping[str, Any] | None,
        matched_rule_ids: Sequence[str],
        reason_code: str | None,
        freshness_bound_ms: int | None,
        valid_until: str | None,
        effective_deadline: datetime | None,
    ) -> Decision:
        materials = snapshot.materials()
        constraints = {
            "freshness_bound_ms": freshness_bound_ms,
            "valid_until": valid_until,
        }
        return Decision(
            decision=responsibility_decision,
            effective_category=effective_category,
            approval_required=approval_required,
            data_scopes=tuple(_freeze(copy.deepcopy(dict(scope))) for scope in data_scopes),
            field_projection=(
                None if field_projection is None else _freeze(copy.deepcopy(dict(field_projection)))
            ),
            matched_rule_ids=tuple(matched_rule_ids),
            reason_code=reason_code,
            materials=_freeze(materials),
            grant_binding=None,
            permit_binding=None,
            effective_deadline=effective_deadline,
            constraints=_freeze(constraints),
        )


__all__ = ["Decision", "LocalPep"]
