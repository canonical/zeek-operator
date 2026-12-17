# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Shared helpers and constants for the Zeek integration tests."""

import time

import jubilant
import pytest

PRINCIPAL_APP = "ubuntu"
ZEEK_APP = "zeek"
ZEEK_TARGET = "zeek.target"
ZEEK_CONF = "/etc/zeek/zeek.conf"
ZEEK_LOG_DIR = "/var/log/zeek"
OTEL_APP = "otelcol"
OTEL_CHANNEL = "0.130/stable"


def wait_for_active(juju: jubilant.Juju, *apps: str) -> jubilant.Status:
    """Wait until the given applications and their units are active."""
    return juju.wait(
        lambda status: jubilant.all_active(status, *apps),
        timeout=juju.wait_timeout,
        error=jubilant.any_error,
    )


def wait_for_file(
    juju: jubilant.Juju,
    units: list[str],
    path: str,
    timeout: float = 120,
) -> None:
    """Wait until every unit has a file at path.

    Raises:
        pytest.fail: If the file is not created before the timeout.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(_file_exists(juju, unit, path) for unit in units):
            return
        time.sleep(2)

    directory = path.rsplit("/", 1)[0]
    details: list[str] = []
    for unit in units:
        try:
            listing = juju.exec(f"ls -la {directory}", unit=unit).stdout
        except jubilant.TaskError as exc:
            listing = str(exc)
        details.append(f"{unit}:\n{listing}")
    pytest.fail(
        f"{path} was not created within {timeout:g}s; directory contents:\n" + "\n".join(details)
    )


def _file_exists(juju: jubilant.Juju, unit: str, path: str) -> bool:
    """Return whether the file exists on the unit."""
    try:
        juju.exec(f"test -f {path}", unit=unit)
    except jubilant.TaskError:
        return False
    return True
