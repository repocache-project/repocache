"""Plan explicit-ID server repository changes without any host or state mutation.

This is a non-authoritative v1 planning primitive for #95. It accepts only
already-validated *candidate* configuration snapshots and produces another
validated candidate. It does NOT inspect trusted persistent state, allocate
durable IDs, authorize NGINX actions, activate routes, publish catalogs, or
remove cached data. The future transactional engine must independently check
the expected generation, authorization, ownership, validation and rollback
on the real host before any commit.
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from repocache.server_derived_catalog_candidate_v1 import _client_url_is_canonical
from repocache.server_install_v1 import (
    ID,
    MAX_INT,
    _host,
    _repository_identity,
    _upstream,
    validate_install_document,
)

_OPERATIONS = frozenset({"add", "update", "enable", "disable", "remove"})


class RepositoryPlanError(ValueError):
    """An inert repository change was refused; messages omit input values."""


def _id(value: Any) -> str:
    if type(value) is not str or ID.fullmatch(value) is None:
        raise RepositoryPlanError("repository_id: invalid or missing explicit ID")
    return value


def _validated_candidate(base: dict[str, Any],
                         proposed: dict[str, Any]) -> dict[str, Any]:
    """Validate untrusted proposals BEFORE copying their nested contents.

    The closed v1 validator enforces JSON-compatible schema, 16-level depth,
    1 MiB encoded bound and host policy before returning its independent copy.
    It also validates deployment/trust references in the actual context.
    """
    if type(proposed) is not dict:
        raise RepositoryPlanError("repository: complete object required")
    isolated = {**base, "repositories": [proposed]}
    return validate_install_document(isolated, for_apply=True)["repositories"][0]


def _reserved_snapshot(
    base: dict[str, Any], reserved_ids: set[str] | frozenset[str] | None
) -> set[str] | frozenset[str]:
    """Check only caller-declared reservations; NEVER assert ledger authority."""
    if type(reserved_ids) not in (set, frozenset) or len(reserved_ids) > 10000:
        raise RepositoryPlanError("reserved_ids: bounded snapshot required")
    # Freeze a mutable caller set, preventing later in-place changes from
    # silently changing the result *after* validation. This is not a trusted
    # atomic ledger snapshot; the real writer must hold its own state lock.
    try:
        snapshot = frozenset(reserved_ids)
    except RuntimeError:
        raise RepositoryPlanError("reserved_ids: concurrent input mutation") from None
    # The caller may modify a mutable set after the first len() check.
    # Validate the *copied* cardinality; this is still not a trusted ledger.
    if len(snapshot) > 10000:
        raise RepositoryPlanError("reserved_ids: bounded snapshot required")
    if any(type(item) is not str or ID.fullmatch(item) is None
           for item in snapshot):
        raise RepositoryPlanError("reserved_ids: invalid ID")
    if not {item["id"] for item in base["repositories"]} <= snapshot:
        raise RepositoryPlanError("reserved_ids: live repository not reserved")
    return snapshot


def _effective_configuration(repo: dict[str, Any]) -> str:
    """Normalize the complete validated configuration, not just identity.

    Layout lists and upstream.allowed_hosts are semantically unordered.
    The upstream URL host/default HTTPS port are canonical; repository tokens,
    URL path, desired_state and cache policy remain significant.
    Missing cache_overrides and an empty object are the same v1 policy.
    """
    return json.dumps(
        {
            "identity": _canonical_identity(repo),
            "trust_key_refs": sorted(
                repo["layout"][
                    "release_key_refs" if repo["kind"] == "apt" else "gpg_key_refs"
                ]
            ),
            "allowed_hosts": sorted(
                _host(host, "upstream.allowed_hosts")
                for host in repo["upstream"]["allowed_hosts"]
            ),
            "desired_state": repo["desired_state"],
            "cache_overrides": repo.get("cache_overrides", {}),
        },
        sort_keys=True, separators=(",", ":"),
    )


def _repository_update_changes(current: dict[str, Any],
                               proposed: dict[str, Any]) -> bool:
    """Compare validated updates, including an explicit client URL repair."""
    if _effective_configuration(current) != _effective_configuration(proposed):
        return True
    return (not _client_url_is_canonical(current["upstream"]["base_url"])
            and _client_url_is_canonical(proposed["upstream"]["base_url"]))


def plan_repository_change(
    current_document: dict[str, Any],
    *,
    current_generation: int,
    operation: str,
    repository_id: str | None = None,
    proposed_repository: dict[str, Any] | None = None,
    reserved_ids: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Build a non-authoritative change intent from a fully IDed v1 snapshot.

    Explicit adds REQUIRE a caller-provided all-time reservation/tombstone
    snapshot. It is neither authenticated nor locked by this pure planner.
    A successful plan never certifies a free ID, current state generation,
    durable ownership, permission, active NGINX route or safe cache reuse.
    The future writer MUST recheck these against trusted durable state while
    holding an exclusive transaction lock, before any commit.
    """
    if type(current_generation) is not int or not 0 <= current_generation <= MAX_INT:
        raise RepositoryPlanError("current_generation: invalid")
    if type(operation) is not str or operation not in _OPERATIONS:
        raise RepositoryPlanError("operation: unsupported")
    base = validate_install_document(current_document, for_apply=True)
    if base["expected_state_generation"] != current_generation:
        raise RepositoryPlanError("expected_state_generation: stale candidate")
    if any("id" not in item for item in base["repositories"]):
        raise RepositoryPlanError("repositories: durable identifiers required")
    if operation == "add":
        reservations = _reserved_snapshot(base, reserved_ids)
    elif reserved_ids is not None:
        raise RepositoryPlanError("reserved_ids: accepted only for add")

    draft = copy.deepcopy(base)
    repos = draft["repositories"]
    positions = {item["id"]: i for i, item in enumerate(repos)}
    target: str

    if operation == "add":
        if repository_id is not None or type(proposed_repository) is not dict:
            raise RepositoryPlanError("add: explicit-ID repository object required")
        target = _id(proposed_repository.get("id"))
        # The proposed object is validated and bounded before any deep copy.
        value = _validated_candidate(base, proposed_repository)
        position = positions.get(target)
        if position is not None:
            if _effective_configuration(repos[position]) != _effective_configuration(value):
                raise RepositoryPlanError("add: repository ID already in use")
        elif target in reservations:
            raise RepositoryPlanError("add: repository ID historically reserved")
        else:
            repos.append(value)
    elif operation == "update":
        target = _id(repository_id)
        if type(proposed_repository) is not dict:
            raise RepositoryPlanError("update: complete repository object required")
        if _id(proposed_repository.get("id")) != target:
            raise RepositoryPlanError("update: repository ID must remain stable")
        if target not in positions:
            raise RepositoryPlanError("update: repository not found")
        value = _validated_candidate(base, proposed_repository)
        if _repository_update_changes(repos[positions[target]], value):
            repos[positions[target]] = value
    else:
        target = _id(repository_id)
        if proposed_repository is not None:
            raise RepositoryPlanError("operation: unexpected repository object")
        position = positions.get(target)
        if operation == "remove":
            if position is not None:
                del repos[position]
        elif position is None:
            raise RepositoryPlanError("state change: repository not found")
        else:
            repos[position]["desired_state"] = (
                "active" if operation == "enable" else "disabled"
            )

    # All changes re-enter the same strict #18/#25 validator; even an
    # "active" desired_state is not evidence of a verified active route.
    validated = validate_install_document(draft, for_apply=True)
    result = {
        "schema_version": 1,
        "operation": operation,
        "repository_id": target,
        "changed": validated != base,
        "status": "PLAN_ONLY",
        "candidate_document": validated,
    }
    if operation == "add":
        result["id_eligibility"] = "CALLER_SNAPSHOT_ONLY"
    return result


def _canonical_identity(repo: dict[str, Any]) -> str:
    """Match the strict v1 validator's identity, ignoring administrative state."""
    host, port, path = _upstream(repo["upstream"]["base_url"])
    return _repository_identity(
        repo["kind"], (host, port, path), repo["layout"]
    )


def propose_automatic_repository_id(
    current_document: dict[str, Any],
    proposed_repository: dict[str, Any],
    *,
    current_generation: int,
    reserved_ids: set[str] | frozenset[str],
) -> dict[str, Any]:
    """Suggest an ID, never reserve it or promise persistent uniqueness.

    A trusted future state engine MUST supply its durable, atomically locked
    *all-time* reservation/tombstone set, then recheck it at commit. This
    routine only computes a reproducible, collision-resistant candidate.
    Callers cannot safely commit its result without that separate engine.
    """
    if type(current_generation) is not int or not 0 <= current_generation <= MAX_INT:
        raise RepositoryPlanError("current_generation: invalid")
    if type(proposed_repository) is not dict or "id" in proposed_repository:
        raise RepositoryPlanError("automatic ID: ID must be omitted")
    existing = validate_install_document(current_document, for_apply=True)
    if existing["expected_state_generation"] != current_generation:
        raise RepositoryPlanError("expected_state_generation: stale candidate")
    if any("id" not in item for item in existing["repositories"]):
        raise RepositoryPlanError("repositories: durable identifiers required")
    reservations = _reserved_snapshot(existing, reserved_ids)

    # Reuse the *same strict input validator* for future candidate identity;
    # never generate IDs based on unvalidated, ambiguous attacker input.
    candidate = _validated_candidate(existing, proposed_repository)
    canonical = _canonical_identity(candidate)
    for present in existing["repositories"]:
        if _canonical_identity(present) == canonical:
            if _effective_configuration(present) != _effective_configuration(candidate):
                raise RepositoryPlanError(
                    "automatic ID: matching identity has different configuration; use update"
                )
            return {"schema_version": 1, "status": "PLAN_ONLY",
                    "repository_id": present["id"], "existing": True,
                    "id_eligibility": "CALLER_SNAPSHOT_ONLY"}

    # Hash the canonical identity rather than an input-supplied display name.
    # Tombstones prevent reuse, even when the same upstream is added later.
    # A fixed 256-attempt cap could falsely exhaust a valid all-time ledger
    # with 256 retired candidates. Try at most N+1 distinct deterministic
    # nonces for N reserved IDs: bounded by the validated 10,000-entry ledger
    # and enough to find a free candidate absent a cryptographic collision.
    # This remains a CALLER SNAPSHOT ONLY, not an authoritative reservation.
    for nonce in range(len(reservations) + 1):
        digest = hashlib.sha256(
            (canonical + "#" + str(nonce)).encode("utf-8")
        ).hexdigest()
        identifier = "repo-" + digest[:32]
        if identifier not in reservations:
            return {"schema_version": 1, "status": "PLAN_ONLY",
                    "repository_id": identifier, "existing": False,
                    "id_eligibility": "CALLER_SNAPSHOT_ONLY"}
    raise RepositoryPlanError("automatic ID: reservation conflict")



def plan_batch_repository_removals(
    current_document: dict[str, Any],
    *,
    current_generation: int,
    repository_ids: tuple[str, ...] = (),
    all_repositories: bool = False,
) -> dict[str, Any]:
    """Prepare one inert batch remove with stable per-target no-op outcomes.

    This implements the frozen CLI *semantics* for remove ID.../--all without
    exposing a new CLI command, mutating trusted state, touching NGINX, or
    deleting any cache. The future authenticated #31 writer must hold its
    actual transaction lock and journal, preserve all-time retired IDs, and
    verify activation/catalog changes before using any proposed state.
    """
    if type(current_generation) is not int or not 0 <= current_generation <= MAX_INT:
        raise RepositoryPlanError("batch removal: invalid generation")
    if type(all_repositories) is not bool:
        raise RepositoryPlanError("batch removal: invalid scope")
    if (type(repository_ids) is not tuple
            or len(repository_ids) > 500
            or (all_repositories and repository_ids)
            or (not all_repositories and not repository_ids)):
        raise RepositoryPlanError("batch removal: invalid selector")
    # Refuse malformed or repeated IDs at the command boundary, before any
    # candidate creation. A missing *valid* ID is a no-op, never an error.
    selected: list[str] = []
    for value in repository_ids:
        selected.append(_id(value))
    if len(set(selected)) != len(selected):
        raise RepositoryPlanError("batch removal: duplicate selector")
    try:
        base = validate_install_document(current_document, for_apply=True)
    except (ValueError, TypeError, RecursionError):
        raise RepositoryPlanError("batch removal: invalid document") from None
    if base["expected_state_generation"] != current_generation:
        raise RepositoryPlanError("batch removal: stale generation")
    if any("id" not in value for value in base["repositories"]):
        raise RepositoryPlanError("batch removal: durable identifiers required")

    present = {value["id"] for value in base["repositories"]}
    if all_repositories:
        selected = sorted(present)
    drop = present.intersection(selected)
    draft = copy.deepcopy(base)
    draft["repositories"] = [
        value for value in draft["repositories"] if value["id"] not in drop
    ]
    try:
        candidate = validate_install_document(draft, for_apply=True)
    except (ValueError, TypeError, RecursionError):
        raise RepositoryPlanError("batch removal: candidate invalid") from None
    return {
        "schema_version": 1,
        "status": "BATCH_REMOVE_PLAN_ONLY",
        "operation": "remove",
        "expected_state_generation": current_generation,
        "selected_all": all_repositories,
        "per_repository": [
            {"repository_id": name,
             "result": "REMOVE_CANDIDATE" if name in drop else "ALREADY_ABSENT"}
            for name in selected
        ],
        "changed": candidate != base,
        "retired_ids_proposed": sorted(drop),
        "candidate_document": candidate,
        "cache_retained": True,
        "retirement_ledger_persisted": False,
        "operator_authorization_verified": False,
        "native_nginx_routes_reconciled": False,
        "active_catalog_reconciled": False,
        "authorizes_nginx_activation": False,
        "authorizes_catalog_publication": False,
        "authorizes_cache_purge": False,
        "authorizes_state_write": False,
    }


# #95 — bounded, non-authorizing all-or-nothing multi-add intent.
class BatchRepositoryAddError(ValueError):
    """Redacted static refusal at the multi-add input boundary."""


def plan_batch_repository_additions(
    current_document: dict[str, Any], *, current_generation: int,
    proposed_repositories: tuple[dict[str, Any], ...],
    reserved_ids: set[str] | frozenset[str],
) -> dict[str, Any]:
    """Preview distinct repository adds as one all-or-nothing candidate.

    An ID-omitted proposal obtains a deterministic suggestion from the
    validated canonical upstream/layout identity. Existing exact matches
    are no-op candidates. Different definitions for an occupied ID,
    repeated targets, duplicate upstream identities and historical
    tombstones refuse the WHOLE preview. The caller's supplied reservation
    set is not proof of a protected all-time, transaction-locked ledger.
    """
    if (type(current_generation) is not int
            or not 0 <= current_generation <= MAX_INT):
        raise BatchRepositoryAddError("BATCH_ADD_GENERATION_INVALID")
    # A bounded 64-item pure batch avoids quadratic repeated schema checks
    # becoming an adversarial untrusted-input work amplifier. Installed
    # transaction sizing remains independently governed.
    if (type(proposed_repositories) is not tuple
            or not 1 <= len(proposed_repositories) <= 64
            or any(type(row) is not dict for row in proposed_repositories)):
        raise BatchRepositoryAddError("BATCH_ADD_PROPOSALS_INVALID")
    try:
        base = validate_install_document(current_document, for_apply=True)
        if base["expected_state_generation"] != current_generation:
            raise BatchRepositoryAddError("BATCH_ADD_STALE_GENERATION")
        if any("id" not in item for item in base["repositories"]):
            raise BatchRepositoryAddError("BATCH_ADD_UNALLOCATED_ID")
        # Check and freeze caller-owned reservation snapshot before planning;
        # it is still untrusted, never durable or authoritative.
        reservations = set(_reserved_snapshot(base, reserved_ids))
    except BatchRepositoryAddError:
        raise
    except (RepositoryPlanError, ValueError, TypeError, RecursionError, OverflowError):
        raise BatchRepositoryAddError("BATCH_ADD_BASE_INVALID") from None

    candidate = base
    per_repository: list[dict[str, Any]] = []
    seen: set[str] = set()
    for proposed in proposed_repositories:
        try:
            auto = "id" not in proposed
            if auto:
                proposed_id = propose_automatic_repository_id(
                    candidate, proposed, current_generation=current_generation,
                    reserved_ids=reservations,
                )["repository_id"]
                complete = {**proposed, "id": proposed_id}
            else:
                proposed_id = proposed["id"]
                complete = proposed
            if type(proposed_id) is not str or proposed_id in seen:
                raise ValueError("duplicate batch target")
            previous = candidate
            plan = plan_repository_change(
                previous, current_generation=current_generation,
                operation="add", proposed_repository=complete,
                reserved_ids=reservations,
            )
            candidate = plan["candidate_document"]
            seen.add(proposed_id)
            reservations.add(proposed_id)
            per_repository.append({
                "repository_id": proposed_id,
                "id_assignment": "AUTO_SUGGESTED" if auto else "EXPLICIT",
                "result": "ADD_CANDIDATE" if plan["changed"] else "ALREADY_PRESENT",
            })
        except (RepositoryPlanError, ValueError, TypeError, RecursionError,
                OverflowError):
            raise BatchRepositoryAddError("BATCH_ADD_REPOSITORY_INVALID") from None

    return {
        "schema_version": 1,
        "status": "BATCH_ADD_PLAN_ONLY",
        "expected_state_generation": current_generation,
        "changed": candidate != base,
        "per_repository": per_repository,
        "candidate_document": candidate,
        "id_eligibility": "CALLER_SNAPSHOT_ONLY",
        "all_time_reservation_ledger_persisted": False,
        "operator_authorization_verified": False,
        "native_nginx_routes_reconciled": False,
        "active_catalog_reconciled": False,
        "authorizes_state_write": False,
        "authorizes_nginx_activation": False,
        "authorizes_catalog_publication": False,
        "authorizes_cache_cleanup": False,
    }


class BatchRepositoryUpdateError(ValueError):
    """A multi-repository config-only update was refused without source data."""


def plan_batch_repository_updates(
    current_document: dict[str, Any], *, current_generation: int,
    proposed_repositories: tuple[dict[str, Any], ...],
) -> dict[str, Any]:
    """Propose up to 64 atomic, identity-preserving repository updates.

    Existing cache identifiers must NEVER be rebound to a different
    canonical origin/layout in this bounded batch: old cache data and the
    previous publisher trust context could otherwise be served from the
    same namespace. A source/layout migration is a separate, authenticated
    add/retire operation, never an implicit in-place cache adoption.

    This function produces only a validated dry-run document. A real writer
    must still authenticate current generation/owner under the #31 lock,
    verify signing references, stage/pin NGINX and reconcile the catalog.
    """
    if (type(current_generation) is not int
            or not 0 <= current_generation <= MAX_INT):
        raise BatchRepositoryUpdateError("BATCH_UPDATE_GENERATION_INVALID")
    if (type(proposed_repositories) is not tuple
            or not 1 <= len(proposed_repositories) <= 64
            or any(type(item) is not dict for item in proposed_repositories)):
        raise BatchRepositoryUpdateError("BATCH_UPDATE_SELECTOR_INVALID")
    try:
        base = validate_install_document(current_document, for_apply=True)
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise BatchRepositoryUpdateError("BATCH_UPDATE_DOCUMENT_INVALID") from None
    if base["expected_state_generation"] != current_generation:
        raise BatchRepositoryUpdateError("BATCH_UPDATE_STALE_GENERATION")
    if any("id" not in row for row in base["repositories"]):
        raise BatchRepositoryUpdateError("BATCH_UPDATE_UNALLOCATED_ID")

    originals = {row["id"]: row for row in base["repositories"]}
    selected: set[str] = set()
    candidate = base
    outcomes: list[dict[str, str]] = []
    to_reconcile: set[str] = set()
    for proposed in proposed_repositories:
        try:
            rid = _id(proposed.get("id"))
            if rid not in originals or rid in selected:
                raise ValueError("unknown or repeated repository")
            # Validate one complete proposal in its actual deployment
            # context *before* computing an identity or making any copy.
            reviewed = _validated_candidate(base, proposed)
            if _canonical_identity(reviewed) != _canonical_identity(originals[rid]):
                raise ValueError("immutable cache source identity")
            planned = plan_repository_change(
                candidate, current_generation=current_generation,
                operation="update", repository_id=rid,
                proposed_repository=reviewed,
            )
            if planned["changed"] and (
                originals[rid]["desired_state"] == "active"
                or reviewed["desired_state"] == "active"
            ):
                to_reconcile.add(rid)
            candidate = planned["candidate_document"]
            selected.add(rid)
            outcomes.append({
                "repository_id": rid,
                "result": "UPDATE_CANDIDATE" if planned["changed"]
                          else "ALREADY_CURRENT",
            })
        except (RepositoryPlanError, ValueError, TypeError, OverflowError,
                RecursionError):
            # No partial candidate or per-target contents escape on failure.
            raise BatchRepositoryUpdateError(
                "BATCH_UPDATE_REPOSITORY_INVALID"
            ) from None
    return {
        "schema_version": 1,
        "status": "BATCH_UPDATE_PLAN_ONLY",
        "expected_state_generation": current_generation,
        "changed": candidate != base,
        "per_repository": outcomes,
        "candidate_document": candidate,
        "identity_preserved_for_all_updated_repositories": True,
        "active_route_reconciliation_candidate_ids": sorted(to_reconcile),
        "authorizes_existing_cache_reuse": False,
        "operator_authorization_verified": False,
        "protected_state_generation_verified": False,
        "upstream_signing_trust_verified": False,
        "native_nginx_routes_reconciled": False,
        "active_catalog_reconciled": False,
        "authorizes_nginx_activation": False,
        "authorizes_catalog_publication": False,
        "authorizes_state_write": False,
        "authorizes_cache_cleanup": False,
    }
