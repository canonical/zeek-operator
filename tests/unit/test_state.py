# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for charm state and interface selection."""

import pytest

import state


def test_parse_interfaces_strips_and_deduplicates() -> None:
    """
    arrange: A comma-separated value with spaces, empty entries and duplicates.
    act: Parse the value.
    assert: The result preserves order and removes duplicates.
    """
    assert state.CharmState.parse_interfaces(" eth0, eth1, ,eth0,eth2 ") == [
        "eth0",
        "eth1",
        "eth2",
    ]


def test_select_interfaces_auto_discovery_excludes_virtual_interfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: Automatic discovery returning excluded and monitorable interfaces.
    act: Select interfaces.
    assert: Only the physical or bond interfaces remain.
    """
    discovered = [
        "lo",
        "eth0",
        "veth123",
        "docker0",
        "br-0123456789ab",
        "br-ens3",
        "br-int",
        "br-tun",
        "br-ex",
        "br-local",
        "lxdbr0",
        "lxcbr0",
        "virbr0",
        "cni0",
        "flannel0",
        "cali0",
        "cilium0",
        "kube-ipvs0",
        "tun0",
        "tap0",
        "wg0",
        "tailscale0",
        "dummy0",
        "ovs-system",
        "vxlan0",
        "genev_sys_6081",
        "vnet0",
        "fan-0",
        "sit0",
        "tunl0",
        "gre0",
        "ip6tnl0",
        "ip6gre0",
        "eth1",
        "bond0",
    ]
    monkeypatch.setattr(state, "discover_interfaces", lambda: discovered)

    assert state.CharmState.select_interfaces("") == ["bond0", "br-ens3", "eth0", "eth1"]
