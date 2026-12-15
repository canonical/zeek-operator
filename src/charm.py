#!/usr/bin/env python3

# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Charmed Operator for Zeek network security monitoring."""

import logging
import typing

import ops

from errors import ZeekError, ZeekInvalidConfigError
from state import CharmState
from zeek import ZeekWorkload

# Log messages can be retrieved using juju debug-log
logger = logging.getLogger(__name__)


def _failed_services_message(failed: list[str], *, restarted: bool) -> str:
    """Build a status message that names the failed services."""
    state = "failed and were restarted" if restarted else "failed"
    message = f"Zeek services {state}: {', '.join(failed)}"
    if not restarted:
        message += "; check monitored-interfaces"
    if len(message) > 200:
        message = f"{message[:197]}..."
    return message


class ZeekCharm(ops.CharmBase):
    """Deploy and operate Zeek on a machine subordinate unit."""

    def __init__(self, *args: typing.Any):
        """Construct the charm.

        Args:
            args: Arguments passed to the ``CharmBase`` constructor.
        """
        super().__init__(*args)
        self._workload = ZeekWorkload()

        # Every event that can change the desired state goes through the same
        # reconciliation path. Non-repeatable lifecycle events (stop and
        # remove) are handled directly instead.
        self.framework.observe(self.on.install, self._reconcile)
        self.framework.observe(self.on.upgrade_charm, self._reconcile)
        self.framework.observe(self.on.start, self._reconcile)
        self.framework.observe(self.on.config_changed, self._reconcile)
        self.framework.observe(self.on.update_status, self._reconcile)
        self.framework.observe(self.on.stop, self._on_stop)
        self.framework.observe(self.on.remove, self._on_remove)

    def _reconcile(self, _: ops.EventBase) -> None:
        """Reconcile the whole Zeek state on this unit.

        Invalid configuration blocks the unit. Workload preparation,
        configuration management and systemd failures propagate so Juju reports
        the unit in error and retries the hook. Failed services block the unit
        but keep it responsive to configuration changes.

        Args:
            _: Event that triggered reconciliation.
        """
        try:
            state = CharmState.from_charm(self)
        except ZeekInvalidConfigError as exc:
            logger.warning("Invalid Zeek configuration: %s", exc)
            self.unit.status = ops.BlockedStatus(str(exc))
            return

        installed = self._workload.installed_version()
        # systemd reset-failed runs before the health check, so capture failures
        # that the recovery start is about to clear.
        earlier_failures = (
            self._workload.failed_services(state.monitored_interfaces)
            if installed is not None
            else []
        )
        if installed is None:
            self.unit.status = ops.MaintenanceStatus("installing Zeek")
        self._workload.install()
        if version := self._workload.version():
            self.unit.set_workload_version(version)
        if not self._workload.apply_config(state.monitored_interfaces):
            # Start even when the last health check failed so systemd
            # reset-failed runs again and the next event can recover.
            self._workload.start()

        current_failures = self._workload.failed_services(state.monitored_interfaces)
        failures = sorted(set(earlier_failures) | set(current_failures))
        if failures:
            restarted = bool(earlier_failures) and not current_failures
            logger.error("Failed Zeek services: %s", ", ".join(failures))
            self.unit.status = ops.BlockedStatus(
                _failed_services_message(failures, restarted=restarted)
            )
            return
        self.unit.status = ops.ActiveStatus()

    def _on_stop(self, _: ops.StopEvent) -> None:
        """Stop Zeek when the subordinate unit is stopped.

        Args:
            _: Stop event.
        """
        try:
            self._workload.stop()
        except ZeekError:
            logger.exception("Failed to stop Zeek while stopping the unit")

    def _on_remove(self, _: ops.RemoveEvent) -> None:
        """Remove the systemd generator link and stop Zeek.

        A stop failure fails the hook so Juju retries the removal instead of
        discarding a unit that still has Zeek running. File cleanup is best
        effort inside the workload.

        Args:
            _: Remove event.
        """
        self.unit.status = ops.MaintenanceStatus("removing Zeek")
        self._workload.remove()


if __name__ == "__main__":  # pragma: nocover
    ops.main(ZeekCharm)
