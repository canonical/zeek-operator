# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for package, PPA and directory preparation."""

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import constants
import zeek

PINNED_NOBLE = constants.ZEEK_PACKAGE_VERSION_BY_CODENAME["noble"]
OLDER_NOBLE = f"{PINNED_NOBLE}~older"
NEWER_NOBLE = f"{PINNED_NOBLE}+newer"


def test_ensure_apt_pin_writes_preference(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """
    arrange: A temporary apt preference path.
    act: Pin the package twice.
    assert: The exact version is pinned and the file is not rewritten.
    """
    pin_file = tmp_path / "zeek-charm.pref"
    monkeypatch.setattr(zeek, "APT_PREFERENCES_FILE", pin_file)
    expected = f"Package: zeek-core\nPin: version {PINNED_NOBLE}\nPin-Priority: 1001\n"

    workload = zeek.ZeekWorkload()
    workload._ensure_apt_pin(PINNED_NOBLE)
    assert pin_file.read_text() == expected

    monkeypatch.setattr(zeek.os, "replace", lambda *_args: pytest.fail("pin rewritten"))
    workload._ensure_apt_pin(PINNED_NOBLE)
    assert pin_file.read_text() == expected


def test_stage_generator_wrapper_is_idempotent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: Temporary generator, wrapper and config paths.
    act: Stage the wrapper, commit it, then stage again.
    assert: The staged wrapper is executable, guards a missing config, and is
        not staged again once committed.
    """
    generator = tmp_path / "zeek-systemd-generator"
    generator.write_text("#!/bin/sh\n")
    wrapper = tmp_path / "system-generators" / "zeek-systemd-generator"
    config_file = Path("/etc/zeek/zeek.conf")
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR", generator)
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek, "ZEEK_CONFIG_FILE", config_file)

    workload = zeek.ZeekWorkload()
    staged = workload._stage_generator_wrapper()
    assert staged is not None
    assert staged.stat().st_mode & 0o777 == 0o700
    content = staged.read_text()
    assert f'[ -f "{config_file}" ] || exit 0' in content
    assert f'--config "{config_file}"' in content

    os.replace(staged, wrapper)
    assert workload._stage_generator_wrapper() is None


def test_stage_generator_wrapper_requires_generator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A host without the upstream Zeek generator.
    act: Stage the wrapper.
    assert: A clear installation error is raised.
    """
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR", tmp_path / "missing")

    with pytest.raises(zeek.ZeekInstallError, match="generator not found"):
        zeek.ZeekWorkload()._stage_generator_wrapper()


def test_ensure_directories_creates_log_mount(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: Temporary spool, logger, log and mount-unit paths.
    act: Prepare the Zeek directories twice.
    assert: The real logger directory is bind-mounted at the log path and
        systemd is asked to start the mount.
    """
    spool_dir = tmp_path / "spool"
    logger_dir = spool_dir / "logger-1"
    log_dir = tmp_path / "var-log-zeek"
    mount_file = tmp_path / "var-log-zeek.mount"
    commands: list[list[str]] = []
    reloads: list[bool] = []
    monkeypatch.setattr(zeek, "ZEEK_SPOOL_DIR", spool_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOGGER_DIR", logger_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_DIR", log_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_UNIT", "var-log-zeek.mount")
    monkeypatch.setattr(zeek.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(zeek.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid()))

    def run(command: list[str]) -> str:
        commands.append(command)
        return ""

    replacements: list[Path] = []
    real_replace = os.replace

    def replace(source: str | os.PathLike[str], destination: str | os.PathLike[str]) -> None:
        replacements.append(Path(destination))
        if len(replacements) > 1:
            raise AssertionError("the mount unit should only be written once")
        real_replace(source, destination)

    monkeypatch.setattr(zeek, "_run", run)
    monkeypatch.setattr(zeek.os, "replace", replace)
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: reloads.append(True))
    monkeypatch.setattr(zeek.ZeekWorkload, "_log_mount_active", lambda _self: True)

    workload = zeek.ZeekWorkload()
    workload._ensure_directories()
    workload._ensure_directories()

    assert logger_dir.is_dir()
    assert log_dir.is_dir()
    assert not log_dir.is_symlink()
    content = mount_file.read_text()
    assert f"What={logger_dir}" in content
    assert f"Where={log_dir}" in content
    assert "Options=bind" in content
    assert replacements == [mount_file]
    assert commands == [[zeek.SYSTEMCTL, "enable", "--now", "var-log-zeek.mount"]]
    assert reloads == [True]


def test_ensure_directories_replaces_legacy_log_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A legacy /var/log/zeek symlink to the logger directory.
    act: Prepare the Zeek directories.
    assert: The symlink is replaced by a real directory exposed by the mount.
    """
    spool_dir = tmp_path / "spool"
    logger_dir = spool_dir / "logger-1"
    logger_dir.mkdir(parents=True)
    log_dir = tmp_path / "var-log-zeek"
    log_dir.symlink_to(logger_dir)
    mount_file = tmp_path / "var-log-zeek.mount"
    monkeypatch.setattr(zeek, "ZEEK_SPOOL_DIR", spool_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOGGER_DIR", logger_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_DIR", log_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_UNIT", "var-log-zeek.mount")
    monkeypatch.setattr(zeek.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(zeek.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid()))
    monkeypatch.setattr(zeek, "_run", lambda _command: "")
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: None)

    zeek.ZeekWorkload()._ensure_directories()

    assert log_dir.is_dir()
    assert not log_dir.is_symlink()
    assert f"What={logger_dir}" in mount_file.read_text()


def test_ubuntu_codename_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: An os-release with a supported codename.
    act: Resolve the PPA suite.
    assert: The codename is returned for both supported bases.
    """
    monkeypatch.setattr(
        zeek.platform, "freedesktop_os_release", lambda: {"VERSION_CODENAME": "noble"}
    )
    assert zeek.ZeekWorkload()._ubuntu_codename() == "noble"

    monkeypatch.setattr(
        zeek.platform, "freedesktop_os_release", lambda: {"VERSION_CODENAME": "resolute"}
    )
    assert zeek.ZeekWorkload()._ubuntu_codename() == "resolute"


def test_ubuntu_codename_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: An os-release with a codename the PPA does not publish.
    act: Resolve the PPA suite.
    assert: A clear installation error is raised.
    """
    monkeypatch.setattr(
        zeek.platform, "freedesktop_os_release", lambda: {"VERSION_CODENAME": "jammy"}
    )

    with pytest.raises(zeek.ZeekInstallError, match="jammy"):
        zeek.ZeekWorkload()._ubuntu_codename()


def test_ensure_ppa_writes_signed_source_and_keyring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: Temporary apt source and keyring paths.
    act: Configure the PPA.
    assert: The embedded key is written to the keyring and the source uses it.
    """
    sources_file = tmp_path / "canonical-is-devops-zeek-charm.list"
    keyring = tmp_path / "zeek-charm.asc"
    monkeypatch.setattr(zeek, "PPA_SOURCES_FILE", sources_file)
    monkeypatch.setattr(zeek, "PPA_KEYRING", keyring)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ubuntu_codename", lambda _self: "noble")

    zeek.ZeekWorkload()._ensure_ppa()

    assert keyring.read_text() == constants.PPA_KEY_FILE.read_text()
    assert sources_file.read_text() == (
        f"deb [signed-by={keyring}] {constants.PPA_URI} noble main\n"
    )


def test_ensure_ppa_is_noop_when_source_and_key_are_valid(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A source file and keyring that already match the charm.
    act: Configure the PPA.
    assert: Neither file is rewritten.
    """
    keyring = tmp_path / "zeek-charm.asc"
    keyring.write_text(constants.PPA_KEY_FILE.read_text())
    sources_file = tmp_path / "canonical-is-devops-zeek-charm.list"
    sources_file.write_text(f"deb [signed-by={keyring}] {constants.PPA_URI} noble main\n")
    monkeypatch.setattr(zeek, "PPA_SOURCES_FILE", sources_file)
    monkeypatch.setattr(zeek, "PPA_KEYRING", keyring)
    monkeypatch.setattr(zeek.ZeekWorkload, "_ubuntu_codename", lambda _self: "noble")

    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the PPA files should not be rewritten")

    monkeypatch.setattr(zeek.os, "replace", fail)

    zeek.ZeekWorkload()._ensure_ppa()

    assert keyring.read_text() == constants.PPA_KEY_FILE.read_text()
    assert sources_file.read_text() == (
        f"deb [signed-by={keyring}] {constants.PPA_URI} noble main\n"
    )


def test_ensure_user_and_group_creates_missing_accounts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A host without the Zeek group or user.
    act: Ensure the user and group exist.
    assert: System group and user accounts are created.
    """
    calls: list[list[str]] = []

    def missing(name: str) -> None:
        raise KeyError(name)

    monkeypatch.setattr(zeek.grp, "getgrnam", missing)
    monkeypatch.setattr(zeek.pwd, "getpwnam", missing)

    def run(command: list[str]) -> str:
        calls.append(command)
        return ""

    monkeypatch.setattr(zeek, "_run", run)

    zeek.ZeekWorkload()._ensure_user_and_group()

    assert calls == [
        [constants.GROUPADD, "--system", constants.ZEEK_GROUP],
        [
            constants.USERADD,
            "--system",
            "--gid",
            constants.ZEEK_GROUP,
            "--home-dir",
            str(constants.ZEEK_PREFIX),
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            constants.ZEEK_USER,
        ],
    ]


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


def test_install_is_noop_when_pinned_version_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A host already running the pinned zeek-core version.
    act: Install the workload.
    assert: No package operation is attempted.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: PINNED_NOBLE,
    )
    monkeypatch.setattr(zeek.apt, "update", lambda: calls.append("update"))
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "_install_package",
        lambda _self, _version: pytest.fail("unexpected package installation"),
    )

    zeek.ZeekWorkload().install()

    assert calls == []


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


def test_install_stages_wrapper_before_stopping(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A loaded target with a stale generator wrapper.
    act: Install the workload.
    assert: The live wrapper stays old while Zeek is stopped, then is replaced.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: PINNED_NOBLE,
    )
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("old wrapper")
    staged = tmp_path / "zeek-systemd-generator.tmp"
    staged.write_text("new wrapper")
    staged.chmod(0o700)
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_stage_generator_wrapper", lambda _self: staged)

    def stop(_name: str) -> None:
        calls.append("stop")
        assert wrapper.read_text() == "old wrapper"

    monkeypatch.setattr(zeek.systemd, "service_stop", stop)

    zeek.ZeekWorkload().install()

    assert calls == ["stop"]
    assert wrapper.read_text() == "new wrapper"
    assert not staged.exists()


def test_install_keeps_old_wrapper_when_stop_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A loaded target whose stop fails while a wrapper is staged.
    act: Install the workload.
    assert: The live wrapper stays old and the staged file is removed.
    """
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: PINNED_NOBLE,
    )
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("old wrapper")
    staged = tmp_path / "zeek-systemd-generator.tmp"
    staged.write_text("new wrapper")
    staged.chmod(0o700)
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_stage_generator_wrapper", lambda _self: staged)

    def fail_stop(_name: str) -> None:
        raise zeek.systemd.SystemdError("stop failed")

    monkeypatch.setattr(zeek.systemd, "service_stop", fail_stop)

    with pytest.raises(zeek.ZeekInstallError, match="failed to stop"):
        zeek.ZeekWorkload().install()

    assert wrapper.read_text() == "old wrapper"
    assert not staged.exists()


def test_install_keeps_target_running_when_apt_update_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A loaded target and an apt cache refresh that fails.
    act: Install the pinned upgrade.
    assert: Zeek is not stopped.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: OLDER_NOBLE,
    )
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def fail_update() -> None:
        raise zeek.apt.PackageError("cache failed")

    monkeypatch.setattr(zeek.apt, "update", fail_update)

    with pytest.raises(zeek.ZeekInstallError, match="apt cache"):
        zeek.ZeekWorkload().install()

    assert calls == []


def test_install_keeps_target_running_when_pin_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A loaded target and a pin missing from the apt cache.
    act: Install the pinned upgrade.
    assert: Zeek is not stopped.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: OLDER_NOBLE,
    )
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def missing(*_args: object, **_kwargs: object) -> None:
        raise zeek.apt.PackageNotFoundError("missing")

    monkeypatch.setattr(zeek.apt.DebianPackage, "from_apt_cache", missing)

    with pytest.raises(zeek.ZeekInstallError, match="not available"):
        zeek.ZeekWorkload().install()

    assert calls == []


def test_install_restores_newer_package_to_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An installed version newer than the pin.
    act: Install the pinned version.
    assert: Zeek stops and apt installs the pin with downgrades allowed.
    """
    calls: list[str] = []
    commands: list[list[str]] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: NEWER_NOBLE,
    )
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def run(command: list[str]) -> str:
        commands.append(command)
        calls.append("apt")
        return ""

    monkeypatch.setattr(zeek, "_run", run)

    zeek.ZeekWorkload().install()

    assert calls == ["stop", "apt"]
    assert commands == [
        [
            constants.APT_GET,
            "-y",
            "--allow-downgrades",
            "-o",
            "Dpkg::Options::=--force-confold",
            "install",
            f"{constants.ZEEK_PACKAGE}={PINNED_NOBLE}",
        ]
    ]


def test_install_stays_stopped_when_apt_install_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A loaded target and an apt install that fails after the stop.
    act: Install the pinned upgrade.
    assert: Zeek stays stopped and the error is raised.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "installed_version",
        lambda _self: OLDER_NOBLE,
    )
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    monkeypatch.setattr(zeek.ZeekWorkload, "start", lambda _self: calls.append("start"))

    def fail(_command: list[str]) -> str:
        raise zeek.ZeekError("install failed")

    monkeypatch.setattr(zeek, "_run", fail)

    with pytest.raises(zeek.ZeekInstallError, match="failed to install the zeek-core package"):
        zeek.ZeekWorkload().install()

    assert calls == ["stop"]


def test_install_restarts_target_when_wrapper_commit_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A loaded target whose staged wrapper cannot be committed.
    act: Install the workload.
    assert: The old wrapper remains and the old target is restarted.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(zeek.ZeekWorkload, "installed_version", lambda _self: PINNED_NOBLE)
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("old wrapper")
    staged = tmp_path / "zeek-systemd-generator.tmp"
    staged.write_text("new wrapper")
    staged.chmod(0o700)
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_stage_generator_wrapper", lambda _self: staged)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "_restart_previous_target",
        lambda _self: calls.append("start"),
    )

    def fail_replace(_source: Path, _target: Path) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(zeek.os, "replace", fail_replace)

    with pytest.raises(zeek.ZeekInstallError, match="failed to write"):
        zeek.ZeekWorkload().install()

    assert wrapper.read_text() == "old wrapper"
    assert not staged.exists()
    assert calls == ["stop", "start"]


def test_install_replaces_wrapper_without_stopping_unloaded_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: An unloaded target with a stale generator wrapper.
    act: Install the workload.
    assert: The wrapper is replaced without calling systemd stop.
    """
    calls: list[str] = []
    _stub_install_dependencies(monkeypatch, "noble")
    monkeypatch.setattr(zeek.ZeekWorkload, "installed_version", lambda _self: PINNED_NOBLE)
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("old wrapper")
    staged = tmp_path / "zeek-systemd-generator.tmp"
    staged.write_text("new wrapper")
    staged.chmod(0o700)
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: False)
    monkeypatch.setattr(zeek.ZeekWorkload, "_stage_generator_wrapper", lambda _self: staged)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    zeek.ZeekWorkload().install()

    assert calls == []
    assert wrapper.read_text() == "new wrapper"


def test_ensure_directories_reports_mount_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: Temporary paths and a systemd reload that fails.
    act: Prepare the Zeek directories.
    assert: The failure is reported as an install error.
    """
    spool_dir = tmp_path / "spool"
    logger_dir = spool_dir / "logger-1"
    log_dir = tmp_path / "var-log-zeek"
    mount_file = tmp_path / "var-log-zeek.mount"
    monkeypatch.setattr(zeek, "ZEEK_SPOOL_DIR", spool_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOGGER_DIR", logger_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_DIR", log_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_UNIT", "var-log-zeek.mount")
    monkeypatch.setattr(zeek.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(zeek.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid()))
    monkeypatch.setattr(zeek, "_run", lambda _command: "")

    def fail() -> None:
        raise zeek.systemd.SystemdError("reload failed")

    monkeypatch.setattr(zeek.systemd, "daemon_reload", fail)

    with pytest.raises(zeek.ZeekInstallError, match="failed to prepare"):
        zeek.ZeekWorkload()._ensure_directories()


def test_ensure_directories_enables_inactive_mount(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: An existing, unchanged mount unit whose mount is not active.
    act: Prepare the Zeek directories twice.
    assert: The unchanged unit is not reloaded but the mount is enabled.
    """
    spool_dir = tmp_path / "spool"
    logger_dir = spool_dir / "logger-1"
    log_dir = tmp_path / "var-log-zeek"
    mount_file = tmp_path / "var-log-zeek.mount"
    commands: list[list[str]] = []
    reloads: list[bool] = []
    monkeypatch.setattr(zeek, "ZEEK_SPOOL_DIR", spool_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOGGER_DIR", logger_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_DIR", log_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_UNIT", "var-log-zeek.mount")
    monkeypatch.setattr(zeek.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(zeek.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid()))

    def run(command: list[str]) -> str:
        commands.append(command)
        return ""

    monkeypatch.setattr(zeek, "_run", run)
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: reloads.append(True))
    active = True
    monkeypatch.setattr(zeek.ZeekWorkload, "_log_mount_active", lambda _self: active)

    workload = zeek.ZeekWorkload()
    workload._ensure_directories()
    commands.clear()
    reloads.clear()

    active = False
    workload._ensure_directories()

    assert commands == [[zeek.SYSTEMCTL, "enable", "--now", "var-log-zeek.mount"]]
    assert reloads == []


def test_ensure_directories_warns_when_target_has_files(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    arrange: A non-mounted log directory containing a file.
    act: Prepare the Zeek directories.
    assert: The bind mount is set up and the hidden files are logged.
    """
    spool_dir = tmp_path / "spool"
    logger_dir = spool_dir / "logger-1"
    log_dir = tmp_path / "var-log-zeek"
    log_dir.mkdir()
    (log_dir / "old.log").write_text("old")
    mount_file = tmp_path / "var-log-zeek.mount"
    monkeypatch.setattr(zeek, "ZEEK_SPOOL_DIR", spool_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOGGER_DIR", logger_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_DIR", log_dir)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_UNIT", "var-log-zeek.mount")
    monkeypatch.setattr(zeek.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(zeek.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid()))
    monkeypatch.setattr(zeek, "_run", lambda _command: "")
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: None)

    with caplog.at_level("WARNING"):
        zeek.ZeekWorkload()._ensure_directories()

    assert "not a mountpoint but contains 1 entries" in caplog.text
    assert "old.log" in caplog.text
