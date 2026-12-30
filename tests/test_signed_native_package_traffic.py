"""Refuse ambiguous traffic evidence without invoking native package tools."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ci_server_signed_dynamic_repository_native import package_transfer

URI = "/__repocache/repos/test/pool/probe.deb"
SOURCE = "/repo/pool/probe.deb"
FRONT = f"GET {URI} 200 71 "
HITS = ["GET " + SOURCE]
REPLIES = [("GET", SOURCE, 200)]


@pytest.mark.parametrize("phase,fields", [
    ("cold", "MISS 200 71"), ("off-1", "- 200 71"), ("off-2", "- 200 71"),
])
def test_one_complete_origin_transfer(phase, fields):
    assert package_transfer(
        phase, URI, SOURCE, 71, ["GET /index 200 11 BYPASS 200 11", FRONT + fields],
        ["GET /index", *HITS], [("GET", "/index", 200), *REPLIES],
    ) == (1, 71)


def test_warm_requires_frontend_transfer_and_origin_silence():
    trace = [FRONT + "HIT - -"]
    assert package_transfer("warm", URI, SOURCE, 71, trace, [], []) == (0, 0)
    for lines, hits, replies in [
        ([], [], []), (trace * 2, [], []), (trace, HITS, []), (trace, [], REPLIES),
        ([FRONT + "HIT 200 71"], [], []), ([FRONT + "MISS 200 71"], HITS, REPLIES),
    ]:
        with pytest.raises(AssertionError, match="TRAFFIC_INVALID"):
            package_transfer("warm", URI, SOURCE, 71, lines, hits, replies)


@pytest.mark.parametrize("change", [
    ("71 MISS", "70 MISS"), ("MISS 200 71", "MISS 200 70"), ("GET", "HEAD"),
    ("MISS", "BYPASS"), ("MISS", "-"), ("test/", "foreign/"), ("deb", "deb?q"),
    ("MISS 200 71", "MISS 206 71"), ("MISS 200 71", "MISS 502, 200 0, 71"),
])
def test_wrong_or_ambiguous_nginx_observations(change):
    with pytest.raises(AssertionError, match="TRAFFIC_INVALID"):
        package_transfer("cold", URI, SOURCE, 71,
                         [(FRONT + "MISS 200 71").replace(*change)], HITS, REPLIES)


def test_origin_must_confirm_exact_request_and_response():
    for hits, replies in [
        ([], REPLIES), (HITS, []), (HITS * 2, REPLIES), (HITS, REPLIES * 2),
        (["GET " + SOURCE + "?q"], REPLIES), (HITS, [("GET", SOURCE, 304)]),
    ]:
        with pytest.raises(AssertionError, match="TRAFFIC_INVALID"):
            package_transfer("cold", URI, SOURCE, 71, [FRONT + "MISS 200 71"], hits, replies)
