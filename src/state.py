# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Charm state and interface selection derived from configuration."""

from __future__ import annotations

import ops
from pydantic.dataclasses import dataclass

from errors import ZeekConfigurationError
from helpers import discover_interfaces, interface_exists, is_excluded_interface


@dataclass(frozen=True)
class CharmState:
    """Validated state used by the charm.

    Attributes:
        monitored_interfaces: Interfaces selected for monitoring.
    """

    monitored_interfaces: list[str]

    @staticmethod
    def parse_interfaces(value: str) -> list[str]:
        """Parse a comma-separated list of interface names.

        Empty entries are ignored and duplicates are removed while preserving the
        order in which interfaces were supplied.

        Args:
            value: Raw charm configuration value.

        Returns:
            The interface names in user-supplied order.
        """
        result: list[str] = []
        seen: set[str] = set()
        for raw_name in value.split(","):
            name = raw_name.strip()
            if not name or name in seen:
                continue
            seen.add(name)
            result.append(name)
        return result

    @classmethod
    def select_interfaces(cls, config_value: str) -> list[str]:
        """Choose the interfaces Zeek should monitor.

        When ``monitored-interfaces`` is set, the charm uses exactly those
        interfaces after checking that each one exists on the unit. When it is
        empty, the charm discovers interfaces automatically, dropping loopback,
        bond/bridge ports, and interfaces that match the automatic-discovery
        exclusion list.

        Args:
            config_value: The ``monitored-interfaces`` configuration value.

        Returns:
            The interfaces to monitor.

        Raises:
            ZeekConfigurationError: If a configured interface does not exist, or
                if automatic discovery finds no monitorable interface.
        """
        explicit = cls.parse_interfaces(config_value)
        if explicit:
            missing = [name for name in explicit if not interface_exists(name)]
            if missing:
                raise ZeekConfigurationError(
                    "network interface(s) not found on this unit: " + ", ".join(missing)
                )
            return explicit

        # Automatic discovery filters by name using EXCLUDED_INTERFACE_PATTERNS
        # (veth*, docker*, br-*, ...). Explicit configuration bypasses that filter
        # and uses the names as given.
        discovered = discover_interfaces()
        selected = sorted(name for name in discovered if not is_excluded_interface(name))
        if not selected:
            raise ZeekConfigurationError("no monitorable network interfaces found on this unit")
        return selected

    @classmethod
    def from_charm(cls, charm: ops.CharmBase) -> CharmState:
        """Build the charm state from the current unit configuration.

        Args:
            charm: The charm instance.

        Returns:
            The validated charm state.

        Raises:
            ZeekConfigurationError: If the configured interfaces are invalid or
                no monitorable interface can be found.
        """
        config_value = str(charm.model.config.get("monitored-interfaces", ""))
        return cls(monitored_interfaces=cls.select_interfaces(config_value))
