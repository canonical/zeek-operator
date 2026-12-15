# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests for the Zeek subordinate charm."""

import logging

import jubilant
import pytest

logger = logging.getLogger(__name__)

PRINCIPAL_APP = "ubuntu"
ZEEK_APP = "zeek"
ZEEK_TARGET = "zeek.target"
ZEEK_CONF = "/etc/zeek/zeek.conf"
ZEEK_LOG_DIR = "/var/log/zeek"


@pytest.fixture(scope="module", name="deployment")
def deployment_fixture(
    juju: jubilant.Juju,
    charm: str,
    base: str,
) -> list[str]:
    """Deploy a principal charm with the Zeek subordinate and return its units."""
    current = juju.status()
    if PRINCIPAL_APP not in current.apps:
        logger.info("Deploying principal application %s on %s", PRINCIPAL_APP, base)
        juju.deploy(
            "ubuntu",
            app=PRINCIPAL_APP,
            base=base,
            channel="latest/edge" if base == "ubuntu@26.04" else "latest/stable",
            constraints={"virt-type": "virtual-machine", "cores": 2, "mem": "4G"},
        )

    if ZEEK_APP not in current.apps:
        logger.info("Deploying subordinate application %s", ZEEK_APP)
        juju.deploy(charm, app=ZEEK_APP, base=base)

    logger.info("Integrating %s with %s", PRINCIPAL_APP, ZEEK_APP)
    try:
        juju.integrate(f"{PRINCIPAL_APP}:juju-info", f"{ZEEK_APP}:general-info")
    except jubilant.CLIError as exc:
        if "already" not in str(exc).lower():
            raise

    status = juju.wait(
        lambda status: jubilant.all_active(status, PRINCIPAL_APP, ZEEK_APP),
        timeout=juju.wait_timeout,
        error=jubilant.any_error,
    )
    units = list(status.get_units(ZEEK_APP))
    if not units:
        raise RuntimeError(f"No {ZEEK_APP} units found after deployment")
    return units


def test_deploy_and_service(juju: jubilant.Juju, deployment: list[str], base: str) -> None:
    """
    arrange: A principal application with the Zeek subordinate integrated.
    act: Inspect the deployed applications and the Zeek process group.
    assert: Both applications are active and zeek.target is running.
    """
    status = juju.status()
    assert status.apps[PRINCIPAL_APP].app_status.current == "active"
    assert status.apps[ZEEK_APP].app_status.current == "active"

    for unit in deployment:
        version = juju.exec(
            '. /etc/os-release; printf "%s" "$VERSION_ID"', unit=unit
        ).stdout.strip()
        assert version == base.removeprefix("ubuntu@"), f"Unexpected workload OS: {version}"

        result = juju.exec(f"systemctl is-active {ZEEK_TARGET}", unit=unit).stdout.strip()
        assert result == "active", f"{ZEEK_TARGET} is not active: {result}"

        juju.exec(f"test -f {ZEEK_CONF}", unit=unit)


def test_configuration_and_logs(juju: jubilant.Juju, deployment: list[str]) -> None:
    """
    arrange: A deployed Zeek subordinate using automatic interface discovery.
    act: Inspect zeek.conf and the live log directory.
    assert: The minimal topology and at least one AF_PACKET interface are
        configured, and Zeek logs are available as real files at /var/log/zeek.
    """
    for unit in deployment:
        config = juju.exec(f"cat {ZEEK_CONF}", unit=unit).stdout
        assert "manager = 1" in config
        assert "loggers = 1" in config
        assert "proxies = 1" in config
        assert "metrics_port = 9991" in config
        assert "interface = af_packet::" in config

        # Loopback is excluded from automatic discovery.
        assert "[interface lo]" not in config

        juju.exec(
            f"sh -c 'for _ in $(seq 1 30); do [ -f {ZEEK_LOG_DIR}/conn.log ] && exit 0; sleep 2; done; exit 1'",
            unit=unit,
        )
        juju.exec(f"mountpoint -q {ZEEK_LOG_DIR}", unit=unit)


def test_explicit_interface_configuration(juju: jubilant.Juju, deployment: list[str]) -> None:
    """
    arrange: A deployed Zeek subordinate.
    act: Configure an explicit interface and wait for reconciliation.
    assert: The interface gets its own zeek.conf section.
    """
    unit = deployment[0]
    links = juju.exec("ip -o link show", unit=unit).stdout.splitlines()
    interface = next(
        (line.split(": ", 2)[1] for line in links if line.split(": ", 2)[1] != "lo"),
        "",
    )
    assert interface, "Could not determine a non-loopback interface"

    juju.config(ZEEK_APP, {"monitored-interfaces": interface})
    juju.wait(
        lambda status: jubilant.all_active(status, ZEEK_APP),
        timeout=juju.wait_timeout,
        error=jubilant.any_error,
    )

    config = juju.exec(f"cat {ZEEK_CONF}", unit=unit).stdout
    assert f"[interface {interface}]" in config
    assert f"interface = af_packet::{interface}" in config
    assert "workers = 1" in config

    # Leave the model in automatic-discovery mode for the remaining tests.
    juju.config(ZEEK_APP, {"monitored-interfaces": ""})


def test_metrics_endpoint(juju: jubilant.Juju, deployment: list[str]) -> None:
    """
    arrange: A deployed Zeek subordinate.
    act: Query the manager metrics endpoint.
    assert: The Prometheus endpoint returns Zeek metrics.
    """
    unit = deployment[0]
    output = juju.exec(
        "curl -fsS http://localhost:9991/metrics | head -n 20",
        unit=unit,
    ).stdout
    assert "zeek" in output.lower() or "# HELP" in output


def test_invalid_interface_blocks_and_recovers(juju: jubilant.Juju, deployment: list[str]) -> None:
    """
    arrange: A deployed Zeek subordinate.
    act: Configure a missing interface, then restore automatic discovery.
    assert: The unit blocks with the validation message and returns to active
        without a manual resolve.
    """
    missing = "zeek-missing0"
    juju.config(ZEEK_APP, {"monitored-interfaces": missing})
    blocked = juju.wait(
        lambda status: status.apps[ZEEK_APP].app_status.current == "blocked",
        timeout=juju.wait_timeout,
        error=jubilant.any_error,
    )
    assert missing in blocked.apps[ZEEK_APP].app_status.message

    juju.config(ZEEK_APP, {"monitored-interfaces": ""})
    juju.wait(
        lambda status: jubilant.all_active(status, ZEEK_APP),
        timeout=juju.wait_timeout,
        error=jubilant.any_error,
    )

    for unit in deployment:
        config = juju.exec(f"cat {ZEEK_CONF}", unit=unit).stdout
        assert missing not in config
