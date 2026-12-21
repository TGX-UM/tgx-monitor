"""Shared test setup: documentation addresses (RFC 5737) stand in for the nodes.

The real node mapping belongs to the private config repository, which runs the
catalogue-bound tests with ``TGXMON_NODES`` set. Here it is captured and replaced
before any module reads it; the few tests that need the real mapping are marked
``real_nodes`` and get it back.
"""

from __future__ import annotations

import os

import pytest

REAL_NODES = os.environ.get("TGXMON_NODES", "")
# Three managers with a Gluster brick and one worker with only a Gluster client.
DOC_NODES = "tgx1=192.0.2.1,tgx2=198.51.100.2,tgx3=203.0.113.3,tgx4=192.0.2.4"
DOC_ALIASES = "h1111111=tgx1,h2222222=tgx2,h3333333=tgx3,h4444444=tgx4"
DOC_MANAGERS = DOC_BRICKS = "tgx1,tgx2,tgx3"
os.environ["TGXMON_NODES"] = DOC_NODES
os.environ["TGXMON_NODE_ALIASES"] = DOC_ALIASES
os.environ["TGXMON_MANAGER_NODES"] = DOC_MANAGERS
os.environ["TGXMON_BRICK_NODES"] = DOC_BRICKS

from tgx_monitor import http  # noqa: E402


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "real_nodes: needs the real TGXMON_NODES mapping")


@pytest.fixture(autouse=True)
def _nodes(request: pytest.FixtureRequest):
    wanted = REAL_NODES if request.node.get_closest_marker("real_nodes") else DOC_NODES
    saved = dict(http.NODES)
    http.NODES.clear()
    http.NODES.update(http.parse_nodes(wanted))
    yield
    http.NODES.clear()
    http.NODES.update(saved)
