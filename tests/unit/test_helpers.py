# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for config rendering."""

import helpers


def test_render_zeek_config_contains_minimal_topology() -> None:
    """
    arrange: Two interfaces to monitor.
    act: Render zeek.conf.
    assert: The minimal topology and one AF_PACKET section per interface are
        present.
    """
    rendered = helpers.render_zeek_config(["eth0", "eth1"])
    interface_sections = [line for line in rendered.splitlines() if line.startswith("[interface ")]

    assert "manager = 1" in rendered
    assert "loggers = 1" in rendered
    assert "proxies = 1" in rendered
    assert "metrics_port = 9991" in rendered
    assert "address = 127.0.0.1" in rendered
    assert "worker_args = AF_Packet::fanout_id=" in rendered
    assert interface_sections == ["[interface eth0]", "[interface eth1]"]
    assert "interface = af_packet::eth0" in rendered
    assert "interface = af_packet::eth1" in rendered
