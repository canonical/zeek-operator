# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Interface discovery, config rendering and fixed host command execution."""

from __future__ import annotations

import fnmatch
import logging
import socket
import subprocess  # nosec B404 - fixed argv, no shell
import zlib

from jinja2 import Environment, FileSystemLoader, select_autoescape

from constants import (
    COMMAND_TIMEOUT_SECONDS,
    DOCKER_BRIDGE_RE,
    EXCLUDED_INTERFACE_PATTERNS,
    SYS_CLASS_NET,
    TEMPLATE_DIR,
    UNSAFE_NAME_CHAR_RE,
    ZEEK_METRICS_BASE_PORT,
)
from errors import ZeekCommandTimeoutError, ZeekError

logger = logging.getLogger(__name__)


def _run(command: list[str]) -> str:
    """Run a command and return its standard output.

    Args:
        command: Command and arguments to execute.

    Returns:
        Standard output of the command.

    Raises:
        ZeekError: If the executable is missing or exits unsuccessfully.
    """
    try:
        result = subprocess.run(  # nosec B603 - fixed argv, no shell
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise ZeekError(f"required executable not found: {command[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ZeekCommandTimeoutError(f"command timed out: {' '.join(command)}") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise ZeekError(f"command failed: {' '.join(command)}: {detail}") from exc
    return result.stdout


def interface_exists(name: str) -> bool:
    """Return whether the kernel has an interface with exactly this name.

    The name is compared against ``socket.if_nameindex``. The
    ``socket.if_nametoindex`` ioctl is not used because the kernel strips an
    ``:alias`` suffix before the lookup, so names such as ``eth0:1`` would be
    accepted even though no such interface exists.

    Args:
        name: Network interface name.

    Returns:
        ``True`` when the interface exists in the current network namespace.
    """
    try:
        return any(ifname == name for _, ifname in socket.if_nameindex())
    except OSError:
        return False


def is_excluded_interface(name: str) -> bool:
    """Return whether automatic discovery should ignore this interface name.

    The patterns cover virtual and container interfaces that are not useful
    for passive monitoring. Explicit ``monitored-interfaces`` configuration
    bypasses this policy.

    Args:
        name: Network interface name.

    Returns:
        ``True`` when the name matches one of the exclusion patterns.
    """
    if DOCKER_BRIDGE_RE.fullmatch(name):
        return True
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in EXCLUDED_INTERFACE_PATTERNS)


def discover_interfaces() -> list[str]:
    """Discover interfaces that can carry monitorable traffic.

    ``socket.if_nameindex`` lists the interfaces in the current network
    namespace. Sysfs then describes each link:

    * ``type`` is the kernel's ``ARPHRD_*`` link type. ``772`` is
      ``ARPHRD_LOOPBACK``, so loopback is skipped by type rather than by
      matching the name ``lo``.
    * ``master`` is a symlink to the upper device when the interface is
      enslaved. A bond or bridge port sees the same packets as its master, so
      monitoring both would duplicate traffic. The port is skipped and the
      master is kept.

    Interfaces whose sysfs attributes cannot be read are ignored because the
    network namespace can change between enumeration and inspection.

    Returns:
        A sorted list of interface names, excluding loopback and enslaved
        ports.
    """
    try:
        names = sorted(name for _, name in socket.if_nameindex())
    except OSError as exc:
        logger.warning("Failed to enumerate network interfaces: %s", exc)
        return []

    interfaces: list[str] = []
    for name in names:
        sysfs = SYS_CLASS_NET / name
        try:
            # 772 is ARPHRD_LOOPBACK.
            if (sysfs / "type").read_text(encoding="utf-8").strip() == "772":
                continue
        except OSError:
            logger.warning("Ignoring interface without sysfs type: %s", name)
            continue

        # Bond/bridge ports duplicate the master's traffic. Keep physical
        # NICs and bonds attached to OVS so Zeek captures the uplink, but skip
        # VM ports and other virtual ports attached to the same master.
        master = sysfs / "master"
        if master.exists():
            try:
                master_name = master.resolve().name
            except OSError:
                master_name = ""
            if master_name == "ovs-system":
                if not ((sysfs / "device").exists() or (sysfs / "bonding").is_dir()):
                    continue
            elif not is_excluded_interface(master_name):
                continue

        interfaces.append(name)
    return interfaces


# zeek.conf is a plain-text systemd-generator configuration, so HTML escaping
# must stay disabled. The only interpolated values are validated interface
# names and a fixed integer port.
JINJA_ENV = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(enabled_extensions=(), default=False),
    keep_trailing_newline=True,
)


def section_names(interfaces: list[str]) -> dict[str, str]:
    """Return safe, unique section names for zeek.conf.

    The section name becomes both an INI section header and part of generated
    systemd unit and slice names. It uses the conservative character set
    shared with Prometheus job names; the real interface name is kept only in
    the ``interface =`` value, so unusual kernel names do not have to be valid
    systemd units.

    Args:
        interfaces: Interfaces to monitor.

    Returns:
        Mapping of interface name to a safe section name.
    """
    names: dict[str, str] = {}
    used: set[str] = set()
    for interface in interfaces:
        # The alias is embedded in an INI header and in systemd unit/slice
        # names, so use the conservative character set. The 15-char cap keeps
        # generated unit names short; collisions get a suffix below.
        base = UNSAFE_NAME_CHAR_RE.sub("_", interface)[:15] or "if"
        if not base[0].isalnum():
            base = f"if_{base}"[:15]
        candidate = base
        suffix = 2
        while candidate in used:
            suffix_str = f"_{suffix}"
            candidate = base[: 15 - len(suffix_str)] + suffix_str
            suffix += 1
        used.add(candidate)
        names[interface] = candidate
    return names


def af_packet_fanout_ids(interfaces: list[str]) -> dict[str, int]:
    """Return a stable, unique AF_PACKET fanout group per interface.

    AF_PACKET workers on different interfaces must use different fanout group
    IDs. A CRC32 of the interface name gives a stable value across charm
    invocations; collisions are resolved deterministically.

    Args:
        interfaces: Interfaces to monitor.

    Returns:
        Mapping of interface name to fanout group ID.
    """
    fanout_ids: dict[str, int] = {}
    used: set[int] = set()
    for interface in sorted(interfaces):
        candidate = zlib.crc32(interface.encode("utf-8")) % 65535 + 1
        while candidate in used:
            candidate = candidate % 65535 + 1
        used.add(candidate)
        fanout_ids[interface] = candidate
    return fanout_ids


def render_zeek_config(interfaces: list[str]) -> str:
    """Render ``zeek.conf`` for the requested interfaces.

    Args:
        interfaces: Interfaces to monitor.

    Returns:
        The rendered configuration file content.
    """
    fanout_ids = af_packet_fanout_ids(interfaces)
    sections = section_names(interfaces)
    interface_configs = [
        {
            "section": sections[interface],
            "name": interface,
            "fanout_id": fanout_ids[interface],
        }
        for interface in interfaces
    ]
    template = JINJA_ENV.get_template("zeek.conf.j2")
    return template.render(
        monitored_interfaces=interface_configs,
        metrics_port=ZEEK_METRICS_BASE_PORT,
    )
