# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Fixtures for charm integration tests."""

import logging
import typing
from collections.abc import Generator

import jubilant
import pytest

logger = logging.getLogger(__name__)

PRINCIPAL_APP = "ubuntu"
ZEEK_APP = "zeek"
OTEL_APP = "otelcol"
OTEL_CHANNEL = "0.130/stable"

WAIT_TIMEOUT_SECONDS = 10 * 60


@pytest.fixture(scope="session", name="base")
def base_fixture(request: pytest.FixtureRequest) -> str:
    """Return the workload base, requiring an explicit choice for reused models."""
    selected = request.config.getoption("--base")
    if selected:
        return selected
    if request.config.getoption("--use-existing") or request.config.getoption("--model"):
        raise pytest.UsageError("Select --base when reusing an existing model")
    return "ubuntu@24.04"


@pytest.fixture(scope="module", name="charm")
def charm_fixture(charm_paths, base: str) -> str:
    """Select the built charm artifact for the requested base."""
    paths = charm_paths["zeek-operator"]
    return paths.path if paths.bases == [None] else paths[base]


@pytest.fixture(scope="session", name="juju")
def juju_fixture(request: pytest.FixtureRequest) -> Generator[jubilant.Juju, None, None]:
    """Pytest fixture that wraps :meth:`jubilant.with_model`."""

    def show_debug_log(juju: jubilant.Juju):
        """Show debug log.

        Args:
            juju: the Juju object.
        """
        if request.session.testsfailed:
            log = juju.debug_log(limit=1000)
            print(log, end="")

    use_existing = request.config.getoption("--use-existing", default=False)
    if use_existing:
        juju = jubilant.Juju(wait_timeout=WAIT_TIMEOUT_SECONDS)
        yield juju
        show_debug_log(juju)
        return

    model = request.config.getoption("--model")
    if model:
        juju = jubilant.Juju(model=model, wait_timeout=WAIT_TIMEOUT_SECONDS)
        yield juju
        show_debug_log(juju)
        return

    keep_models = typing.cast(bool, request.config.getoption("--keep-models"))
    with jubilant.temp_model(keep=keep_models) as juju:
        juju.wait_timeout = WAIT_TIMEOUT_SECONDS
        yield juju
        show_debug_log(juju)
        return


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


def _integrate(juju: jubilant.Juju, provider: str, requirer: str) -> None:
    """Integrate two endpoints, tolerating an existing relation."""
    try:
        juju.integrate(provider, requirer)
    except jubilant.CLIError as exc:
        if "already" not in str(exc).lower():
            raise


@pytest.fixture(scope="module", name="otelcol_unit")
def otelcol_unit_fixture(
    juju: jubilant.Juju,
    deployment: list[str],
    base: str,
) -> str:
    """Deploy the collector on the principal and relate it to Zeek."""
    current = juju.status()
    if OTEL_APP not in current.apps:
        logger.info("Deploying COS collector %s", OTEL_APP)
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
    unit = next(iter(status.get_units(OTEL_APP)), None)
    if unit is None:
        raise RuntimeError(f"No {OTEL_APP} unit found after deployment")
    return unit
