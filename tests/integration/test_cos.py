# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests for Zeek telemetry collection through the COS agent."""

import jubilant
import pytest
import yaml

PRINCIPAL_APP = "ubuntu"
ZEEK_APP = "zeek"
ZEEK_LOG_DIR = "/var/log/zeek"
OTEL_APP = "otelcol"
OTEL_CHANNEL = "0.130/stable"

LOG_RECEIVER = "filelog/var-log"
COS_AGENT_RECEIVER_PREFIX = "prometheus/cos-agent/"


def _integrate(juju: jubilant.Juju, provider: str, requirer: str) -> None:
    """Integrate two endpoints, tolerating an existing relation."""
    try:
        juju.integrate(provider, requirer)
    except jubilant.CLIError as exc:
        if "already" not in str(exc).lower():
            raise


def test_otel_configures_zeek_logs_and_metrics(
    juju: jubilant.Juju,
    deployment: list[str],
    base: str,
) -> None:
    """
    arrange: Zeek with a cos-agent relation and an OpenTelemetry collector
        deployed on the same principal.
    act: Inspect the collector config and read a Zeek log inside the snap
        sandbox.
    assert: The collector includes /var/log, has the Zeek scrape targets, and
        can read the Zeek log file.
    """
    current = juju.status()
    if OTEL_APP not in current.apps:
        juju.deploy(
            "opentelemetry-collector",
            app=OTEL_APP,
            channel=OTEL_CHANNEL,
            base=base,
        )

    _integrate(juju, f"{PRINCIPAL_APP}:juju-info", f"{OTEL_APP}:juju-info")
    _integrate(juju, f"{ZEEK_APP}:cos-agent", f"{OTEL_APP}:cos-agent")

    def ready(status: jubilant.Status) -> bool:
        otel_units = status.get_units(OTEL_APP)
        if not otel_units:
            return False
        return status.apps[ZEEK_APP].app_status.current == "active" and all(
            unit.juju_status.current == "idle" for unit in otel_units.values()
        )

    status = juju.wait(ready, timeout=max(juju.wait_timeout, 15 * 60), error=jubilant.any_error)

    for unit in deployment:
        juju.exec(
            f"sh -c 'for _ in $(seq 1 60); do "
            f"[ -f {ZEEK_LOG_DIR}/conn.log ] && exit 0; sleep 2; done; exit 1'",
            unit=unit,
        )

    units = list(status.get_units(OTEL_APP))
    if not units:
        pytest.fail("No OpenTelemetry collector unit was found")
    unit = units[0]

    config_path = f"/etc/otelcol/config.d/{unit.replace('/', '_')}.yaml"
    config = yaml.safe_load(juju.exec(f"cat {config_path}", unit=unit).stdout)
    receivers = config["receivers"]

    assert "/var/log/**/*log" in receivers[LOG_RECEIVER]["include"]

    metrics_receiver = next(
        value for name, value in receivers.items() if name.startswith(COS_AGENT_RECEIVER_PREFIX)
    )
    targets = {
        target
        for job in metrics_receiver["config"]["scrape_configs"]
        for static_config in job["static_configs"]
        for target in static_config["targets"]
    }
    assert {"localhost:9991", "localhost:9992", "localhost:9993"} <= targets
    assert any(
        target.startswith("localhost:") and int(target.rsplit(":", 1)[1]) >= 9994
        for target in targets
    )

    services = juju.exec("snap services opentelemetry-collector", unit=unit).stdout
    service = next(
        line.split()[0]
        for line in services.splitlines()
        if line.strip().startswith("opentelemetry-collector.")
    )
    output = juju.exec(
        f"snap run --shell {service} -c 'head -c 64 /var/log/zeek/conn.log'",
        unit=unit,
    ).stdout
    assert output.strip(), "the collector cannot read the Zeek log file"
