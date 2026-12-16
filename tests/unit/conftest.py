# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Shared fixtures for Zeek unit tests.

Tests patch values on the module that owns them.
"""

from pathlib import Path

import pytest

import zeek


@pytest.fixture(name="config_file")
def config_file_fixture(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point the workload at a temporary zeek.conf and return its path."""
    config_file = tmp_path / "zeek.conf"
    monkeypatch.setattr(zeek, "ZEEK_CONFIG_FILE", config_file)
    return config_file
