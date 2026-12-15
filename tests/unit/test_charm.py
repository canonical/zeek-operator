# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for the Zeek charm event handling."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import ops
import ops.testing
import pytest

import charm
import state
from charm import ZeekCharm


@pytest.fixture(name="workload")
def workload_fixture(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Mock the workload methods and return their mocks."""
    workload = SimpleNamespace(
        install=MagicMock(return_value=False),
        installed_version=MagicMock(return_value="9.0.2-0ubuntu1~noble1"),
        version=MagicMock(return_value="9.0.2"),
        apply_config=MagicMock(return_value=True),
        start=MagicMock(),
        failed_services=MagicMock(return_value=[]),
        stop=MagicMock(),
        remove=MagicMock(),
    )
    for name, mock in vars(workload).items():
        monkeypatch.setattr(charm.ZeekWorkload, name, mock)
    return workload


@pytest.mark.parametrize("event_name", ["install", "upgrade_charm", "start", "update_status"])
def test_reconcile_events(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    event_name: str,
) -> None:
    """
    arrange: A unit with one discoverable interface.
    act: Run an event that triggers reconciliation.
    assert: The workload is installed, configured and the unit is active.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])

    event = getattr(context.on, event_name)
    state_out = context.run(
        event(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.install.assert_called_once()
    workload.apply_config.assert_called_once_with(["eth0"])
    assert state_out.unit_status == ops.testing.ActiveStatus()
    assert state_out.workload_version == "9.0.2"


def test_reconcile_checks_health_before_restarting_unchanged_config(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An unchanged config with a failed worker.
    act: Run the config-changed hook.
    assert: Zeek is not restarted and the unit is blocked.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.return_value = False
    workload.failed_services.return_value = ["zeek-worker-eth0@1.service"]

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_not_called()
    assert state_out.unit_status == ops.testing.BlockedStatus("Zeek services failed; see logs")


def test_reconcile_starts_after_install_stopped_target(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An install that stopped Zeek for a package replacement, with a
        previously failed worker.
    act: Run the upgrade-charm hook.
    assert: Zeek is restarted before the post-start health check blocks.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.install.return_value = True
    workload.apply_config.return_value = False
    workload.failed_services.return_value = ["zeek-worker-eth0@1.service"]

    state_out = context.run(
        context.on.upgrade_charm(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_called_once()
    assert state_out.unit_status == ops.testing.BlockedStatus("Zeek services failed; see logs")
