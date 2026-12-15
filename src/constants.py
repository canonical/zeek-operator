# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Host paths, package versions and interface policy used by the Zeek charm."""

from __future__ import annotations

import re
from pathlib import Path

ZEEK_PREFIX = Path("/opt/zeek")
ZEEK_CONFIG_FILE = Path("/etc/zeek/zeek.conf")
ZEEK_SYSTEMD_GENERATOR = ZEEK_PREFIX / "bin/zeek-systemd-generator"
ZEEK_SYSTEMD_GENERATOR_WRAPPER = Path("/etc/systemd/system-generators/zeek-systemd-generator")
ZEEK_SPOOL_DIR = ZEEK_PREFIX / "var/spool/zeek"
ZEEK_LOGGER_DIR = ZEEK_SPOOL_DIR / "logger-1"
ZEEK_LOG_DIR = Path("/var/log/zeek")
ZEEK_LOG_MOUNT_UNIT = "var-log-zeek.mount"
ZEEK_LOG_MOUNT_FILE = Path("/etc/systemd/system/var-log-zeek.mount")
SYS_CLASS_NET = Path("/sys/class/net")
ZEEK_TARGET = "zeek.target"
ZEEK_PACKAGE = "zeek-core"

# Pinned zeek-core versions from the charm PPA. Bump the entry for a supported
# Ubuntu release when adopting a new workload version; the install and
# upgrade-charm hooks install the new pin.
ZEEK_PACKAGE_VERSION_BY_CODENAME = {
    "noble": "9.0.2-0ubuntu1~noble1",
    "resolute": "9.0.2-0ubuntu1~resolute1",
}
SUPPORTED_UBUNTU_CODENAMES = frozenset(ZEEK_PACKAGE_VERSION_BY_CODENAME)

ZEEK_USER = "zeek"
ZEEK_GROUP = "zeek"

# Zeek assigns metrics ports sequentially: manager, logger, proxy, then each
# worker. The charm pins the first port to 9991 so the metrics endpoint stays
# predictable across reconciliations.
ZEEK_METRICS_BASE_PORT = 9991

PPA_URI = "https://ppa.launchpadcontent.net/canonical-is-devops/zeek-charm/ubuntu"
PPA_KEY_FILE = Path(__file__).parent / "keys" / "zeek-charm.asc"
PPA_KEYRING = Path("/etc/apt/keyrings/zeek-charm.asc")
APT_PREFERENCES_FILE = Path("/etc/apt/preferences.d/zeek-charm.pref")
PPA_SOURCES_FILE = Path("/etc/apt/sources.list.d/canonical-is-devops-zeek-charm.list")

APT_GET = "/usr/bin/apt-get"
GROUPADD = "/usr/sbin/groupadd"
SYSTEMCTL = "/usr/bin/systemctl"
USERADD = "/usr/sbin/useradd"
COMMAND_TIMEOUT_SECONDS = 600

TEMPLATE_DIR = Path(__file__).parent / "templates"

# Additional interfaces excluded from automatic discovery. Explicit
# ``monitored-interfaces`` configuration bypasses this list.
EXCLUDED_INTERFACE_PATTERNS = (
    "lo",
    "veth*",
    "docker*",
    "lxdbr*",
    "lxcbr*",
    "virbr*",
    "cni*",
    "flannel*",
    "cali*",
    "cilium*",
    "kube-ipvs0",
    "tun*",
    "tap*",
    "wg*",
    "tailscale*",
    "dummy*",
    "ovs-system",
    "vxlan*",
    "genev*",
    "vnet*",
    "fan-*",
    "sit*",
    "tunl*",
    "gre*",
    "ip6tnl*",
    "ip6gre*",
    "br-int",
    "br-tun",
    "br-ex",
    "br-local",
    "br-data",
    "br-provider",
    "br-physnet*",
    "qvo*",
    "qvb*",
    "qbr*",
)

# Docker creates bridges named br-<12 hexadecimal characters>. Other br-*
# interfaces, such as Juju's br-<nic>, carry the host uplink and must stay.
DOCKER_BRIDGE_RE = re.compile(r"^br-[0-9a-f]{12}$")

# Kernel interface names can break zeek.conf, systemd unit names, or
# Prometheus job names, so keep only [A-Za-z0-9_] in the section alias.
UNSAFE_NAME_CHAR_RE = re.compile(r"[^A-Za-z0-9_]")
