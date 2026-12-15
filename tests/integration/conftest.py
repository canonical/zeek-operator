# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Fixtures for charm integration tests."""

import typing
from collections.abc import Generator

import jubilant
import pytest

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
