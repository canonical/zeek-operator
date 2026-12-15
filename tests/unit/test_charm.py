# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for the Zeek charm event handling."""

import logging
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


def test_config_changed_applies_explicit_interfaces(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: Configuration naming two interfaces.
    act: Run the config-changed hook.
    assert: Both interfaces are passed to the workload and the unit is active.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state, "interface_exists", lambda _name: True)

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": "eth0,eth1"}),
    )

    workload.apply_config.assert_called_once_with(["eth0", "eth1"])
    workload.install.assert_called_once()
    assert state_out.unit_status == ops.testing.ActiveStatus()


@pytest.mark.parametrize(
    ("config_value", "discovered", "expected_status"),
    [
        (
            "eth9",
            ["eth0"],
            "network interface(s) not found on this unit: eth9",
        ),
        (
            "",
            ["docker0", "veth123"],
            "no monitorable network interfaces found on this unit",
        ),
    ],
)
def test_config_changed_blocks_on_interface_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    config_value: str,
    discovered: list[str],
    expected_status: str,
) -> None:
    """
    arrange: Configuration naming a missing interface, or discovery with none.
    act: Run the config-changed hook.
    assert: The unit is blocked with the validation message and nothing is
        configured.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state, "discover_interfaces", lambda: discovered)
    monkeypatch.setattr(state, "interface_exists", lambda name: name in discovered)

    with caplog.at_level(logging.WARNING):
        state_out = context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": config_value}),
        )

    assert state_out.unit_status == ops.testing.BlockedStatus(expected_status)
    assert expected_status in caplog.text
    workload.apply_config.assert_not_called()


def test_config_changed_start_failure_raises_service_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload that cannot start the new configuration.
    act: Run the config-changed hook.
    assert: The service error propagates so Juju reports the unit in error.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    message = "failed to start zeek.target"

    def select_eth0(_value: str) -> list[str]:
        return ["eth0"]

    workload.apply_config.side_effect = ZeekServiceError(message)
    monkeypatch.setattr(state.CharmState, "select_interfaces", select_eth0)

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": ""}),
        )

    assert isinstance(exc_info.value.__cause__, ZeekServiceError)


def test_reconcile_blocks_before_installing_when_interfaces_fail(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: Interface selection failing before installation.
    act: Run the install hook.
    assert: The workload is not installed or configured.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)

    def fail(_value: str) -> list[str]:
        raise ZeekInvalidConfigError("interface missing")

    monkeypatch.setattr(state.CharmState, "select_interfaces", fail)

    state_out = context.run(context.on.install(), ops.testing.State())

    workload.install.assert_not_called()
    workload.apply_config.assert_not_called()
    assert state_out.unit_status == ops.testing.BlockedStatus("interface missing")


@pytest.mark.parametrize("event_name", ["stop", "remove"])
def test_lifecycle_events(
    workload: SimpleNamespace,
    event_name: str,
) -> None:
    """
    arrange: A deployed unit.
    act: Run the stop or remove hook.
    assert: The matching workload lifecycle method is called.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    event = getattr(context.on, event_name)
    context.run(event(), ops.testing.State())

    getattr(workload, event_name).assert_called_once()


def test_reconcile_blocks_when_a_zeek_service_failed(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload whose target is active but one worker service failed.
    act: Run the config-changed hook.
    assert: The unit is blocked and names the failed service.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.failed_services.return_value = ["zeek-worker-enp5s0@1.service"]

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    assert state_out.unit_status == ops.testing.BlockedStatus(
        "Zeek services failed: zeek-worker-enp5s0@1.service; check monitored-interfaces"
    )


def test_reconcile_inspection_failure_raises_service_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload whose failed-service inspection errors.
    act: Run the config-changed hook.
    assert: The service error propagates so Juju reports the unit in error.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.failed_services.side_effect = ZeekServiceError("systemctl failed")

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": ""}),
        )

    assert isinstance(exc_info.value.__cause__, ZeekServiceError)


def test_stop_event_logs_a_stop_failure(
    workload: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    arrange: A workload whose stop fails during unit shutdown.
    act: Run the stop hook.
    assert: The failure is logged and the hook does not fail.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    workload.stop.side_effect = ZeekError("stop failed")

    with caplog.at_level(logging.ERROR):
        context.run(context.on.stop(), ops.testing.State())

    assert "Failed to stop Zeek while stopping the unit" in caplog.text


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
    assert state_out.unit_status == ops.testing.BlockedStatus(
        "Zeek services failed: zeek-worker-eth0@1.service; check monitored-interfaces"
    )


def test_reconcile_starts_unchanged_config_once(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An unchanged, healthy config.
    act: Run the config-changed hook.
    assert: Zeek starts once and the unit becomes active.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.return_value = False

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_called_once()
    assert state_out.unit_status == ops.testing.ActiveStatus()


def test_reconcile_does_not_start_changed_config_itself(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A changed config handled by apply_config.
    act: Run the config-changed hook.
    assert: The charm does not start Zeek a second time.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])

    context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    workload.start.assert_not_called()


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
    workload.start.side_effect = ZeekServiceError("start failed")

    with pytest.raises(ops.testing.errors.UncaughtCharmError) as exc_info:
        context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": ""}),
        )

    assert isinstance(exc_info.value.__cause__, ZeekServiceError)


def test_remove_failure_is_logged(
    workload: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    arrange: A workload whose remove fails.
    act: Run the remove hook.
    assert: The failure is logged and the hook does not fail.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    workload.remove.side_effect = ZeekError("remove failed")

    with caplog.at_level(logging.ERROR):
        context.run(context.on.remove(), ops.testing.State())

    assert "Failed to remove Zeek while removing the unit" in caplog.text
