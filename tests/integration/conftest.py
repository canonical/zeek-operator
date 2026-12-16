# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Fixtures for charm integration tests."""

import logging
import typing
from collections.abc import Generator

import jubilant
import pytest

from integration.constants import PRINCIPAL_APP, ZEEK_APP

logger = logging.getLogger(__name__)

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
