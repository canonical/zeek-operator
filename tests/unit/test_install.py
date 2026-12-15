# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for package installation."""

from unittest.mock import MagicMock

import pytest

import constants
import zeek

PINNED_NOBLE = zeek.ZEEK_PACKAGE_VERSION_BY_CODENAME["noble"]
OLDER_NOBLE = f"{PINNED_NOBLE}~older"


def _stub_install_dependencies(monkeypatch: pytest.MonkeyPatch, codename: str) -> None:
    """Replace install steps that touch the host with no-ops."""
    pinned_package = MagicMock()
    pinned_package.version = 1
    installed_package = MagicMock()
    installed_package.version = 1
    monkeypatch.setattr(zeek.ZeekWorkload, "_ensure_ppa", lambda _self: None)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ensure_apt_pin", lambda _self, _version: None)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ensure_user_and_group", lambda _self: None)
    monkeypatch.setattr(zeek.ZeekWorkload, "_stage_generator_wrapper", lambda _self: None)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ensure_directories", lambda _self: None)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: False)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ubuntu_codename", lambda _self: codename)
    monkeypatch.setattr(zeek.apt, "update", lambda: None)
    monkeypatch.setattr(zeek, "_run", lambda _command: "")
    monkeypatch.setattr(
        zeek.apt.DebianPackage, "from_apt_cache", lambda *_args, **_kwargs: pinned_package
    )
    monkeypatch.setattr(
        zeek.apt.DebianPackage,
        "from_installed_package",
        lambda *_args, **_kwargs: installed_package,
    )


@pytest.mark.parametrize(
    ("codename", "pinned_version"),
    [
        ("noble", constants.ZEEK_PACKAGE_VERSION_BY_CODENAME["noble"]),
        ("resolute", constants.ZEEK_PACKAGE_VERSION_BY_CODENAME["resolute"]),
    ],
)
def test_install_installs_the_pinned_version(
    monkeypatch: pytest.MonkeyPatch, codename: str, pinned_version: str
) -> None:
    """
    arrange: A host without zeek-core and a supported Ubuntu codename.
    act: Install the workload.
    assert: The version pinned for that codename is installed.
    """
    calls: list[str] = []
    commands: list[list[str]] = []
    _stub_install_dependencies(monkeypatch, codename)
    monkeypatch.setattr(zeek.ZeekWorkload, "installed_version", lambda _self: None)
    monkeypatch.setattr(zeek.apt, "update", lambda: calls.append("update"))

    def run(command: list[str]) -> str:
        commands.append(command)
        calls.append("apt")
        return ""

    monkeypatch.setattr(zeek, "_run", run)

    zeek.ZeekWorkload().install()

    assert calls == ["update", "apt"]
    assert commands == [
        [
            constants.APT_GET,
            "-y",
            "--allow-downgrades",
            "-o",
            "Dpkg::Options::=--force-confold",
            "install",
            f"{constants.ZEEK_PACKAGE}={pinned_version}",
        ]
    ]


@pytest.mark.parametrize(
    ("loaded", "expected"),
    [
        (True, ["update", "stop", "apt"]),
        (False, ["update", "apt"]),
    ],
)
def test_install_stops_target_before_upgrade(
    monkeypatch: pytest.MonkeyPatch, loaded: bool, expected: list[str]
) -> None:
    """
    arrange: A host running an older package, with and without a loaded target.
    act: Install the pinned upgrade.
    assert: The cache is refreshed and a loaded Zeek is stopped before apt
        replaces the binary.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: OLDER_NOBLE,
    )
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: loaded)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))
    monkeypatch.setattr(zeek.apt, "update", lambda: calls.append("update"))

    def run(_command: list[str]) -> str:
        calls.append("apt")
        return ""

    monkeypatch.setattr(zeek, "_run", run)

    zeek.ZeekWorkload().install()

    assert calls == expected


def test_install_does_not_restart_target_after_apt_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A loaded target whose package install times out.
    act: Install the pinned upgrade.
    assert: The target is stopped, not restarted while dpkg may still be
        running, and the timeout is reported as an install error.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(zeek.ZeekWorkload, "installed_version", lambda _self: OLDER_NOBLE)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))
    monkeypatch.setattr(zeek.ZeekWorkload, "start", lambda _self: calls.append("start"))

    def timeout(_self: zeek.ZeekWorkload, _version: str) -> None:
        raise zeek.ZeekCommandTimeoutError("timed out")

    monkeypatch.setattr(zeek.ZeekWorkload, "_install_package", timeout)

    with pytest.raises(zeek.ZeekInstallError, match="timed out"):
        zeek.ZeekWorkload().install()

    assert calls == ["stop"]
