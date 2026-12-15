# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for host helpers and config rendering."""

import subprocess  # nosec B404 - test only
from pathlib import Path

import pytest

import helpers


def test_discover_interfaces_skips_loopback_and_enslaved_members(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A sysfs tree with loopback and bond members.
    act: Discover interfaces.
    assert: Loopback and enslaved members are skipped; the bond is kept.
    """
    net_dir = tmp_path / "net"
    for name in ("lo", "eth0", "eth1", "bond0", "eth2"):
        (net_dir / name).mkdir(parents=True)
        (net_dir / name / "type").write_text("772" if name == "lo" else "1")
    (net_dir / "eth0" / "master").symlink_to(net_dir / "bond0")
    (net_dir / "eth1" / "master").symlink_to(net_dir / "bond0")

    monkeypatch.setattr(helpers, "SYS_CLASS_NET", net_dir)
    monkeypatch.setattr(
        helpers.socket,
        "if_nameindex",
        lambda: [(1, "lo"), (2, "eth0"), (3, "eth1"), (4, "bond0"), (5, "eth2")],
    )

    assert helpers.discover_interfaces() == ["bond0", "eth2"]


def test_discover_interfaces_keeps_port_under_excluded_master(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A physical port enslaved to the excluded OVS system interface.
    act: Discover interfaces.
    assert: The physical port is kept so Zeek can capture the OVS uplink.
    """
    net_dir = tmp_path / "net"
    for name in ("eth0", "bond0", "ovs-system", "qvo123"):
        (net_dir / name).mkdir(parents=True)
        (net_dir / name / "type").write_text("1")
    (net_dir / "eth0" / "device").mkdir()
    (net_dir / "bond0" / "bonding").mkdir()
    (net_dir / "eth0" / "master").symlink_to(net_dir / "ovs-system")
    (net_dir / "bond0" / "master").symlink_to(net_dir / "ovs-system")
    (net_dir / "qvo123" / "master").symlink_to(net_dir / "ovs-system")

    monkeypatch.setattr(helpers, "SYS_CLASS_NET", net_dir)
    monkeypatch.setattr(
        helpers.socket,
        "if_nameindex",
        lambda: [(1, "eth0"), (2, "bond0"), (3, "ovs-system"), (4, "qvo123")],
    )

    assert helpers.discover_interfaces() == ["bond0", "eth0", "ovs-system"]


def test_discover_interfaces_skips_physical_port_under_juju_bridge(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A Juju bridge with its physical NIC enslaved beneath it.
    act: Discover interfaces.
    assert: The bridge is kept and the physical port is skipped.
    """
    net_dir = tmp_path / "net"
    for name in ("ens3", "br-ens3"):
        (net_dir / name).mkdir(parents=True)
        (net_dir / name / "type").write_text("1")
    (net_dir / "ens3" / "master").symlink_to(net_dir / "br-ens3")

    monkeypatch.setattr(helpers, "SYS_CLASS_NET", net_dir)
    monkeypatch.setattr(
        helpers.socket,
        "if_nameindex",
        lambda: [(1, "ens3"), (2, "br-ens3")],
    )

    assert helpers.discover_interfaces() == ["br-ens3"]


def test_interface_exists_uses_kernel_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A kernel interface list containing eth0 but not eth9.
    act: Check both interfaces.
    assert: Existence follows the kernel.
    """
    monkeypatch.setattr(
        helpers.socket,
        "if_nameindex",
        lambda: [(1, "lo"), (2, "eth0")],
    )

    assert helpers.interface_exists("eth0") is True
    assert helpers.interface_exists("eth9") is False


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


def test_af_packet_fanout_ids_are_stable_and_unique() -> None:
    """
    arrange: A list of interfaces.
    act: Build fanout group IDs twice.
    assert: IDs are stable across calls and unique per interface.
    """
    first = helpers.af_packet_fanout_ids(["eth0", "eth1", "eth2"])
    second = helpers.af_packet_fanout_ids(["eth1", "eth0", "eth2"])

    assert first == second
    assert len(set(first.values())) == 3
    assert all(1 <= value <= 65535 for value in first.values())


def test_section_names_are_safe_unique_and_preserve_interface_names() -> None:
    """
    arrange: Interface names containing characters unsafe for systemd/INI.
    act: Render the config.
    assert: Section names are safe and unique, while the real interface names
        are preserved in the AF_PACKET values.
    """
    interfaces = ["foo]bar", "foo@bar", "eth0.100", "br-123"]
    rendered = helpers.render_zeek_config(interfaces)
    sections = [line for line in rendered.splitlines() if line.startswith("[interface ")]

    assert sections == [
        "[interface foo_bar]",
        "[interface foo_bar_2]",
        "[interface eth0_100]",
        "[interface br_123]",
    ]
    for interface in interfaces:
        assert f"interface = af_packet::{interface}" in rendered


def test_interface_exists_requires_an_exact_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A kernel interface list containing eth0.
    act: Check names that only match an ioctl alias or contain injected lines.
    assert: Only the exact interface name is accepted.
    """
    monkeypatch.setattr(
        helpers.socket,
        "if_nameindex",
        lambda: [(1, "lo"), (2, "eth0")],
    )

    assert helpers.interface_exists("eth0:1") is False
    assert helpers.interface_exists("eth0\n[interface injected]") is False


def test_interface_exists_handles_kernel_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A kernel interface listing that fails.
    act: Check whether the interface exists.
    assert: The name is treated as absent.
    """

    def fail() -> list[tuple[int, str]]:
        raise OSError("netlink failed")

    monkeypatch.setattr(helpers.socket, "if_nameindex", fail)

    assert helpers.interface_exists("eth0") is False


def test_run_reports_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A command that exceeds its timeout.
    act: Run the command.
    assert: A dedicated timeout error is raised so callers can avoid recovery
        actions while the command's descendants may still be running.
    """

    def fail(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=["apt-get"], timeout=600)

    monkeypatch.setattr(helpers.subprocess, "run", fail)

    with pytest.raises(helpers.ZeekCommandTimeoutError, match="timed out"):
        helpers._run(["apt-get", "install"])
