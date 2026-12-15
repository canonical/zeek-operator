#!/usr/bin/env python3

# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Charmed Operator for Zeek network security monitoring."""

import logging
import typing

import ops
from charms.grafana_agent.v0.cos_agent import COSAgentProvider

from errors import ZeekError, ZeekRollbackError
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

        Interface resolution, installation, configuration rendering and
        service supervision are all idempotent and are evaluated on every
        event that can change them.

        Args:
            _: Event that triggered reconciliation.
        """
        try:
            if self._workload.installed_version() is None:
                self.unit.status = ops.MaintenanceStatus("installing Zeek")
            state = CharmState.from_charm(self)
            self._workload.install()
            if version := self._workload.version():
                self.unit.set_workload_version(version)
            self._workload.apply_config(state.monitored_interfaces)
        except ZeekRollbackError:
            logger.exception("New Zeek config failed; previous config restored")
            self.unit.status = ops.BlockedStatus(
                "new Zeek config failed to start; running previous config"
            )
            return
        except ZeekError as exc:
            logger.exception("Failed to reconcile Zeek: %s", exc)
            self.unit.status = ops.BlockedStatus("failed to reconcile Zeek; see logs")
            return

        try:
            failed = self._workload.failed_services()
        except ZeekError:
            logger.exception("Failed to inspect Zeek services")
            self.unit.status = ops.BlockedStatus("failed to inspect Zeek services; see logs")
            return
        if failed:
            logger.error("Failed Zeek services: %s", ", ".join(failed))
            self.unit.status = ops.BlockedStatus("Zeek services failed; see logs")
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
        except ZeekError:
            interfaces = []
        return metrics_endpoints(interfaces)


if __name__ == "__main__":  # pragma: nocover
    ops.main(ZeekCharm)
