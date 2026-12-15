# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for the Zeek charm event handling."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import ops
import ops.testing
import pytest

import charm
import state
from charm import ZeekCharm
from errors import ZeekConfigurationError, ZeekError, ZeekRollbackError


@pytest.fixture(name="workload")
def workload_fixture(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Mock the workload methods and return their mocks."""
    workload = SimpleNamespace(
        install=MagicMock(),
        installed_version=MagicMock(return_value="9.0.2-0ubuntu1~noble1"),
        version=MagicMock(return_value="9.0.2"),
        apply_config=MagicMock(),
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
    ("config_value", "discovered", "expected_error"),
    [
        ("eth9", ["eth0"], "eth9"),
        ("", ["docker0", "veth123"], "no monitorable"),
    ],
)
def test_config_changed_blocks_on_interface_error(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    config_value: str,
    discovered: list[str],
    expected_error: str,
) -> None:
    """
    arrange: Configuration naming a missing interface, or discovery with none.
    act: Run the config-changed hook.
    assert: The unit is blocked, the error is logged and nothing is configured.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state, "discover_interfaces", lambda: discovered)
    monkeypatch.setattr(state, "interface_exists", lambda name: name in discovered)

    with caplog.at_level(logging.ERROR):
        state_out = context.run(
            context.on.config_changed(),
            ops.testing.State(config={"monitored-interfaces": config_value}),
        )

    assert state_out.unit_status == ops.testing.BlockedStatus("failed to reconcile Zeek; see logs")
    assert expected_error in caplog.text
    workload.apply_config.assert_not_called()


def test_config_changed_reports_configuration_failure(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload that cannot apply the configuration.
    act: Run the config-changed hook.
    assert: The unit is blocked with the workload error.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    message = "failed to start zeek.target"

    def select_eth0(_value: str) -> list[str]:
        return ["eth0"]

    workload.apply_config.side_effect = ZeekConfigurationError(message)
    monkeypatch.setattr(state.CharmState, "select_interfaces", select_eth0)

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    assert state_out.unit_status == ops.testing.BlockedStatus("failed to reconcile Zeek; see logs")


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
        raise ZeekConfigurationError("interface missing")

    monkeypatch.setattr(state.CharmState, "select_interfaces", fail)

    state_out = context.run(context.on.install(), ops.testing.State())

    workload.install.assert_not_called()
    workload.apply_config.assert_not_called()
    assert state_out.unit_status == ops.testing.BlockedStatus("failed to reconcile Zeek; see logs")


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

    assert state_out.unit_status == ops.testing.BlockedStatus("Zeek services failed; see logs")


def test_reconcile_blocks_when_service_inspection_fails(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A workload whose failed-service inspection errors.
    act: Run the config-changed hook.
    assert: The unit is blocked rather than reported active.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.failed_services.side_effect = ZeekError("systemctl failed")

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    assert state_out.unit_status == ops.testing.BlockedStatus(
        "failed to inspect Zeek services; see logs"
    )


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


def test_reconcile_reports_rolled_back_config(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A new config that fails to start but restores the previous one.
    act: Run the config-changed hook.
    assert: The unit is blocked with the rollback status.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0"])
    workload.apply_config.side_effect = ZeekRollbackError("previous configuration restored")

    state_out = context.run(
        context.on.config_changed(),
        ops.testing.State(config={"monitored-interfaces": ""}),
    )

    assert state_out.unit_status == ops.testing.BlockedStatus(
        "new Zeek config failed to start; running previous config"
    )


def test_cos_agent_relation_publishes_all_process_endpoints(
    workload: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A cos-agent relation and two monitored interfaces.
    act: Run the relation-joined hook.
    assert: The unit databag contains scrape targets for every Zeek process.
    """
    context = ops.testing.Context(charm_type=ZeekCharm)
    monkeypatch.setattr(state.CharmState, "select_interfaces", lambda _value: ["eth0", "eth1"])
    relation = ops.testing.Relation(endpoint="cos-agent", interface="cos_agent")

    state_out = context.run(
        context.on.relation_joined(relation),
        ops.testing.State(
            config={"monitored-interfaces": "eth0,eth1"},
            relations={relation},
        ),
    )

    relation_out = state_out.get_relation(relation.id)
    payload = json.loads(relation_out.local_unit_data["config"])
    targets = sorted(
        target
        for job in payload["metrics_scrape_jobs"]
        for static_config in job["static_configs"]
        for target in static_config["targets"]
    )

    assert targets == [
        "localhost:9991",
        "localhost:9992",
        "localhost:9993",
        "localhost:9994",
        "localhost:9995",
    ]
