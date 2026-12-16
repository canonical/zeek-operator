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
from errors import ZeekError, ZeekInvalidConfigError, ZeekServiceError


@pytest.fixture(name="workload")
def workload_fixture(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Mock the workload methods and return their mocks."""
    workload = SimpleNamespace(
        install=MagicMock(),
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


def test_reconcile_restarts_unchanged_config_before_blocking(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An unchanged config with a failed worker.
    act: Run the config-changed hook.
    assert: Zeek is restarted, then the unit is blocked with the unit name.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.return_value = False
    workload.failed_services.return_value = ["zeek-worker-eth0@1.service"]

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_called_once()
    assert state_out.unit_status == ops.testing.BlockedStatus(
        "Zeek services failed: zeek-worker-eth0@1.service; check monitored-interfaces"
    )


def test_reconcile_blocks_on_invalid_interface(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: Interface selection rejecting the configured interface.
    act: Run the config-changed hook.
    assert: The unit is blocked with the validation message and nothing is
        installed.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    message = "network interface(s) not found on this unit: eth9"

    def fail(_value: str) -> list[str]:
        raise ZeekInvalidConfigError(message)

    monkeypatch.setattr(state.CharmState, "select_interfaces", fail)

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": "eth9"}),
    )

    workload.install.assert_not_called()
    assert state_out.unit_status == ops.testing.BlockedStatus(message)


def test_reconcile_start_failure_raises_service_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An unchanged config whose start fails.
    act: Run the config-changed hook.
    assert: The service error propagates so Juju reports the unit in error.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.return_value = False
    workload.start.side_effect = ZeekServiceError("failed to start zeek.target")

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": ""}),
        )

    assert isinstance(exc_info.value.__cause__, ZeekServiceError)


def test_reconcile_inspection_failure_raises_service_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload whose service inspection fails.
    act: Run the config-changed hook.
    assert: The service error propagates so Juju reports the unit in error.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.failed_services.side_effect = ZeekServiceError("failed to query Zeek services")

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": ""}),
        )

    assert isinstance(exc_info.value.__cause__, ZeekServiceError)


def test_remove_failure_propagates(
    workload: SimpleNamespace,
) -> None:
    """
    arrange: A workload whose remove fails.
    act: Run the remove hook.
    assert: The failure propagates so Juju retries the removal.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    workload.remove.side_effect = ZeekError("remove failed")

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(context.on.remove(), ops.testing.State())

    assert isinstance(exc_info.value.__cause__, ZeekError)


def test_reconcile_reports_worker_failure_cleared_by_recovery(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An unchanged config with a worker that failed before the hook and
        is healthy again after the recovery start.
    act: Run the config-changed hook.
    assert: The unit is blocked for this reconcile and names the worker
        instead of reporting active.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.return_value = False
    workload.failed_services.side_effect = [
        ["zeek-worker-eth0@1.service"],
        [],
    ]

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_called_once()
    assert state_out.unit_status == ops.testing.BlockedStatus(
        "Zeek services failed: zeek-worker-eth0@1.service; check monitored-interfaces"
    )


def test_reconcile_skips_failure_snapshot_for_changed_config(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A changed configuration handled by apply_config.
    act: Run the config-changed hook.
    assert: Only the post-start health check queries services.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.failed_services.assert_called_once_with(["eth0"])
    assert state_out.unit_status == ops.testing.ActiveStatus()
