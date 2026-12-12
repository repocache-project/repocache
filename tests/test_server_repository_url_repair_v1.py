"""Explicit spelling repair across existing inert repository planners."""
import base64
from copy import deepcopy
from hashlib import sha256
import json

import pytest

from repocache.server_derived_catalog_candidate_v1 import DerivedCatalogCandidateError
from repocache.server_repository_plan_v1 import (
    BatchRepositoryUpdateError,
    _canonical_identity,
    plan_batch_repository_updates,
    plan_repository_change,
)
from repocache.server_repository_reconcile_v1 import (
    ReconciliationPlanError,
    preview_declarative_nginx_from_untrusted_document,
)
from repocache.server_repository_v2_transition_v1 import (
    RepositoryV2TransitionError,
    plan_repository_v2_batch_transition,
    plan_repository_v2_transition,
)
from test_server_derived_catalog_candidate_v1 import doc, pins, preview, strict_preview
from test_server_derived_catalog_client_contract_v1 import client
from test_server_repository_reconcile_v1 import (
    _native_state_bytes, _v2_native_envelope_fixture_state,
)

APT = "debian-trixie-main"
DNF = "almalinux-baseos"
IMPLICIT = "https://mirror.example.invalid/Apt/Case/"
EXPLICIT = "https://mirror.example.invalid:443/Apt/Case/"
MIXED_HOST = "https://Mirror.example.invalid/Apt/Case/"
PADDED_PORT = "https://mirror.example.invalid:0443/Apt/Case/"
REPAIRS = [
    (MIXED_HOST, IMPLICIT),
    (PADDED_PORT, EXPLICIT),
    ("https://Mirror.example.invalid:08443/Apt/Case/",
     "https://mirror.example.invalid:8443/Apt/Case/"),
]


def _proposal(source, url):
    row = deepcopy(source["repositories"][0])
    row["upstream"]["base_url"] = url
    return row


def _document(url, *, active=True):
    source = doc(active=(APT, DNF) if active else (DNF,))
    source["repositories"][0]["upstream"]["base_url"] = url
    return source


def _plan_updates(source, row, generation):
    partial = {**source, "repositories": [row]}
    return (
        plan_repository_change(
            source, current_generation=generation, operation="update",
            repository_id=APT, proposed_repository=row,
        ),
        plan_batch_repository_updates(
            source, current_generation=generation, proposed_repositories=(row,),
        ),
        preview_declarative_nginx_from_untrusted_document(
            source, partial, current_generation=generation,
            candidate_pins_by_repository=pins(source),
            ca_bundle_path="/etc/ssl/certs/ca-certificates.crt",
        ),
    )


def _v2_update(previous, row, *, batch, stale=False):
    arguments = {
        "expected_generation": previous["state_generation"],
        "expected_previous_state_sha256": (
            "0" * 64 if stale else sha256(_native_state_bytes(previous)).hexdigest()
        ),
        "operation": "update",
        "decision_sha256": "b" * 64,
    }
    if batch:
        return plan_repository_v2_batch_transition(
            previous, **arguments, proposed_repositories=(row,),
        )
    return plan_repository_v2_transition(
        previous, **arguments, repository_id=APT, proposed_repository=row,
    )


def _assert_inert(*plans):
    for plan in plans:
        assert all(value is False for key, value in plan.items()
                   if key.startswith("authorizes_"))


@pytest.mark.parametrize("old_url,new_url", REPAIRS)
@pytest.mark.parametrize("active", [True, False])
def test_explicit_repair_flows_into_reapproval_and_catalog(old_url, new_url, active):
    source = _document(old_url, active=active)
    row = _proposal(source, new_url)
    source_before, row_before = deepcopy(source), deepcopy(row)
    assert _canonical_identity(row) == _canonical_identity(source["repositories"][0])
    expected = {**source, "repositories": [row, source["repositories"][1]]}

    single, batch, declarative = _plan_updates(source, row, 0)
    for result in (single, batch):
        assert result["changed"] is True
        assert result["candidate_document"] == expected
    assert batch["per_repository"] == [{"repository_id": APT, "result": "UPDATE_CANDIDATE"}]
    assert batch["active_route_reconciliation_candidate_ids"] == ([APT] if active else [])
    assert declarative["declarative_change_requested"] is True
    assert declarative["proposed_state_generation"] == 1
    assert declarative["fresh_approval_required_ids"] == [APT]
    assert declarative["desired_config_revalidation_ids"] == ([APT] if active else [])
    assert declarative["deployment_approval_required"] is False
    assert declarative["next_generation_configuration_preview"] == {
        **expected, "expected_state_generation": 1,
    }
    _assert_inert(single, batch, declarative)
    assert source == source_before and row == row_before

    for build in (preview, strict_preview):
        if active:
            with pytest.raises(DerivedCatalogCandidateError, match="CLIENT_URL_INVALID"):
                build(source)
        catalog = build(declarative["next_generation_configuration_preview"])["candidate_catalog"]
        assert client._validate_catalog("https://cache.example.invalid", catalog) == catalog
        apt_upstreams = [mapping["upstream"] for mapping in catalog["repositories"]
                         if mapping["cache"].endswith(f"/{APT}/")]
        assert apt_upstreams == ([new_url] if active else [])

    again = _plan_updates(expected, row, 0)
    assert all(not result["changed"] for result in again[:2])
    assert again[2]["next_generation_configuration_preview"] is None
    assert again[2]["fresh_approval_required_ids"] == []


@pytest.mark.parametrize("batch", [False, True])
def test_v2_repair_preserves_ledger_and_binds_successor_approval(batch):
    source = _document(PADDED_PORT)
    row = _proposal(source, EXPLICIT)
    previous = _v2_native_envelope_fixture_state(source, generation=1)
    previous["id_reservations"].append({
        "id": "retired-example",
        "canonical_identity_sha256": "f" * 64,
        "status": "retired",
    })
    original = deepcopy(previous)
    with pytest.raises(RepositoryV2TransitionError, match="PREDECESSOR_MISMATCH"):
        _v2_update(previous, row, batch=batch, stale=True)
    result = _v2_update(previous, row, batch=batch)
    assert result["changed"] is True
    successor = result["proposed_snapshot"]
    assert successor["state_generation"] == 2
    assert successor["id_reservations"] == previous["id_reservations"]
    assert successor["repository_records"] == previous["repository_records"]
    raw = base64.b64decode(successor["configuration_base64"], validate=True)
    assert json.loads(raw) == {
        **source, "expected_state_generation": 2,
        "repositories": [row, source["repositories"][1]],
    }
    assert successor["configuration_sha256"] == sha256(raw).hexdigest()
    assert successor["configuration_sha256"] != previous["configuration_sha256"]
    assert successor["approval_reference"] == {
        "source": "operator", "decision_sha256": "b" * 64,
        "configuration_sha256": sha256(raw).hexdigest(), "expected_generation": 1,
    }
    repeated = _v2_update(successor, row, batch=batch)
    assert repeated["changed"] is False and repeated["proposed_snapshot"] is None
    assert previous == original
    _assert_inert(result, repeated)


@pytest.mark.parametrize("old_url,new_url", [
    (IMPLICIT, EXPLICIT), (EXPLICIT, IMPLICIT), (IMPLICIT, MIXED_HOST),
    (MIXED_HOST, PADDED_PORT),
])
def test_other_equivalent_spellings_remain_true_noops(old_url, new_url):
    source = _document(old_url)
    row = _proposal(source, new_url)
    single, batch, declarative = _plan_updates(source, row, 0)
    assert single["candidate_document"] == batch["candidate_document"] == source
    assert single["changed"] is batch["changed"] is False
    assert declarative["declarative_change_requested"] is False
    assert declarative["desired_config_revalidation_ids"] == []
    assert declarative["fresh_approval_required_ids"] == []


def test_repair_does_not_bypass_identity_or_validation():
    source = _document(MIXED_HOST)
    renamed_path = _proposal(source, "https://mirror.example.invalid/apt/Case/")
    with pytest.raises(BatchRepositoryUpdateError, match="BATCH_UPDATE_REPOSITORY_INVALID"):
        plan_batch_repository_updates(
            source, current_generation=0, proposed_repositories=(renamed_path,),
        )
    with pytest.raises(ReconciliationPlanError, match="identity reassignment"):
        preview_declarative_nginx_from_untrusted_document(
            source, {**source, "repositories": [renamed_path]}, current_generation=0,
            candidate_pins_by_repository=pins(source),
            ca_bundle_path="/etc/ssl/certs/ca-certificates.crt",
        )
    previous = _v2_native_envelope_fixture_state(source, generation=1)
    for batch in (False, True):
        for url in ("https://mirror.example.invalid:bad/Apt/Case/",
                    renamed_path["upstream"]["base_url"]):
            with pytest.raises(RepositoryV2TransitionError, match="CANDIDATE_INVALID"):
                _v2_update(previous, _proposal(source, url), batch=batch)
