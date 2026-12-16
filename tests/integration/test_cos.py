# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests for Zeek telemetry collection through the COS agent."""

import jubilant
import yaml

ZEEK_LOG_DIR = "/var/log/zeek"
LOG_RECEIVER = "filelog/var-log"
COS_AGENT_RECEIVER_PREFIX = "prometheus/cos-agent/"


def test_otel_configures_zeek_logs_and_metrics(
    juju: jubilant.Juju,
    deployment: list[str],
    otelcol_unit: str,
) -> None:
    """
    arrange: Zeek with a cos-agent relation and an OpenTelemetry collector
        deployed on the same principal by the fixture.
    act: Inspect the collector config and read a Zeek log inside the snap
        sandbox.
    assert: The collector includes /var/log, has the Zeek scrape targets, and
        can read the Zeek log file.
    """
    unit = otelcol_unit
    for zeek_unit in deployment:
        juju.exec(
            f"sh -c 'for _ in $(seq 1 60); do "
            f"[ -f {ZEEK_LOG_DIR}/conn.log ] && exit 0; sleep 2; done; exit 1'",
            unit=zeek_unit,
        )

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
