#!/usr/bin/env python3

# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Charmed Operator for Zeek network security monitoring."""

import logging
import typing

import ops
from charms.grafana_agent.v0.cos_agent import COSAgentProvider

from errors import ZeekError, ZeekInvalidConfigError
from state import CharmState
from zeek import ZeekWorkload, metrics_endpoints

# Log messages can be retrieved using juju debug-log
logger = logging.getLogger(__name__)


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

        # COSAgentProvider observes cos-agent relation_joined and
        # relation_changed itself; no separate charm observers are needed.
        self._cos_agent = COSAgentProvider(
            self,
            scrape_configs=self._scrape_configs,
            refresh_events=[self.on.config_changed, self.on.update_status, self.on.upgrade_charm],
        )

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

        if self._workload.installed_version() is None:
            self.unit.status = ops.MaintenanceStatus("installing Zeek")
        self._workload.install()
        if version := self._workload.version():
            self.unit.set_workload_version(version)
        earlier_failures: list[str] = []
        if not self._workload.apply_config(state.monitored_interfaces):
            # start() runs reset-failed, so remember failures it is about to
            # clear. A changed config has no previous workers to report.
            earlier_failures = self._workload.failed_services()
            self._workload.start()

        failures = sorted(
            set(earlier_failures) | set(self._workload.failed_services(state.monitored_interfaces))
        )
        if failures:
            logger.error("Failed Zeek services: %s", ", ".join(failures))
            self.unit.status = ops.BlockedStatus(_failed_services_message(failures))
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

    def _scrape_configs(self) -> list[dict[str, typing.Any]]:
        """Build the cos-agent scrape configurations.

        The provider asks for these on relation events and on configuration
        changes. Re-resolving the selection here keeps the relation data in
        sync even when the provider handles a relation event before the charm
        has reconciled.

        Returns:
            Prometheus scrape configurations for every Zeek process.
        """
        try:
            interfaces = CharmState.from_charm(self).monitored_interfaces
        except ZeekInvalidConfigError as exc:
            logger.warning("Invalid Zeek configuration; COS scrape targets are empty: %s", exc)
            interfaces = []
        return metrics_endpoints(interfaces)


def _failed_services_message(failures: list[str]) -> str:
    """Return a short status message that names the failed services."""
    names = ", ".join(failures[:3])
    if len(failures) > 3:
        names += f" (+{len(failures) - 3} more)"
    return f"Zeek services failed: {names}; check monitored-interfaces"


if __name__ == "__main__":  # pragma: nocover
    ops.main(ZeekCharm)
