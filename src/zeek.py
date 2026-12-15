# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Manage the Zeek package, configuration and systemd lifecycle.

The module owns the parts of the charm that talk to the host: package
installation, the systemd generator wrapper, config application and service
lifecycle. Host tools are invoked through ``_run`` with fixed absolute paths
and argv lists; no shell is used.
"""

from __future__ import annotations

import grp
import logging
import os
import platform
import pwd
import subprocess  # nosec B404 - host tools
import tempfile
import typing
from dataclasses import dataclass
from pathlib import Path

from charmlibs import apt, systemd

from constants import (
    APT_GET,
    APT_PREFERENCES_FILE,
    GROUPADD,
    PPA_KEY_FILE,
    PPA_KEYRING,
    PPA_SOURCES_FILE,
    PPA_URI,
    SUPPORTED_UBUNTU_CODENAMES,
    SYSTEMCTL,
    USERADD,
    ZEEK_CONFIG_FILE,
    ZEEK_GROUP,
    ZEEK_LOG_DIR,
    ZEEK_LOGGER_DIR,
    ZEEK_METRICS_BASE_PORT,
    ZEEK_PACKAGE,
    ZEEK_PACKAGE_VERSION_BY_CODENAME,
    ZEEK_PREFIX,
    ZEEK_SPOOL_DIR,
    ZEEK_SYSTEMD_GENERATOR,
    ZEEK_SYSTEMD_GENERATOR_WRAPPER,
    ZEEK_TARGET,
    ZEEK_USER,
)
from errors import (
    ZeekConfigurationError,
    ZeekError,
    ZeekInstallError,
    ZeekRollbackError,
)
from helpers import _run, render_zeek_config, section_names

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ConfigChange:
    """Configuration replaced by an apply operation."""

    previous: str | None
    desired: str


def metrics_endpoints(interfaces: list[str]) -> list[dict[str, typing.Any]]:
    """Build cos-agent scrape configurations for every Zeek process.

    Args:
        interfaces: Interfaces being monitored.

    Returns:
        A list of Prometheus scrape configurations pointing at localhost ports.
    """
    sections = section_names(interfaces)
    endpoints = [
        _scrape_config("manager", ZEEK_METRICS_BASE_PORT),
        _scrape_config("logger", ZEEK_METRICS_BASE_PORT + 1),
        _scrape_config("proxy", ZEEK_METRICS_BASE_PORT + 2),
    ]
    for index, interface in enumerate(interfaces):
        endpoints.append(
            _scrape_config(
                f"worker_{sections[interface]}",
                ZEEK_METRICS_BASE_PORT + 3 + index,
                {"zeek_interface": interface},
            )
        )
    return endpoints


def _scrape_config(
    process: str, port: int, extra_labels: dict[str, str] | None = None
) -> dict[str, typing.Any]:
    """Build one cos-agent scrape configuration.

    Args:
        process: Zeek process name used in the job name.
        port: Local metrics port.
        extra_labels: Additional Prometheus labels.

    Returns:
        A Prometheus scrape configuration dictionary.
    """
    labels = {
        "juju_charm": "zeek",
        "zeek_process": process,
        **(extra_labels or {}),
    }
    return {
        "job_name": f"zeek_{process}",
        "metrics_path": "/metrics",
        "static_configs": [
            {
                "targets": [f"localhost:{port}"],
                "labels": labels,
            }
        ],
    }


class ZeekWorkload:
    """Install and manage the Zeek workload."""

    def install(self) -> None:
        """Ensure the pinned Zeek package and the systemd generator are present.

        When the installed version differs from the pin, the apt cache is
        refreshed and the pinned version is checked first. Zeek is stopped only
        when the package can be replaced, so a failed cache refresh or an
        unavailable pin leaves the workload running. The next start reloads
        systemd and starts the new binary.

        Raises:
            ZeekInstallError: If the package repository, package, user or
                systemd generator wrapper cannot be prepared.
        """
        self._ensure_ppa()
        self._ensure_pinned_package()
        self._ensure_user_and_group()
        wrapper = self._stage_generator_wrapper()
        if wrapper is not None:
            try:
                was_loaded = self._stop_target_for(
                    "before changing the generator",
                    only_if_loaded=True,
                    error=ZeekInstallError,
                )
                try:
                    os.replace(wrapper, ZEEK_SYSTEMD_GENERATOR_WRAPPER)
                except OSError as exc:
                    if was_loaded:
                        self._restart_previous_target()
                    raise ZeekInstallError(
                        f"failed to write {ZEEK_SYSTEMD_GENERATOR_WRAPPER}: {exc}"
                    ) from exc
            finally:
                try:
                    wrapper.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Failed to remove staged wrapper %s", wrapper)
        self._ensure_directories()

    def _ensure_pinned_package(self) -> None:
        """Install the pinned package unless it is already present."""
        pinned_version = ZEEK_PACKAGE_VERSION_BY_CODENAME[self._ubuntu_codename()]
        installed_version = self.installed_version()
        if installed_version != pinned_version:
            self._ensure_pinned_available(pinned_version)
        self._ensure_apt_pin(pinned_version)
        if installed_version == pinned_version:
            return
        self._install_pinned_package(pinned_version)

    def _ensure_apt_pin(self, pinned_version: str) -> None:
        """Keep apt from moving zeek-core away from the charm's pin.

        A priority above 1000 makes apt prefer the pinned version even when
        that means downgrading, so unattended upgrades cannot replace it.

        Args:
            pinned_version: Exact package version to pin.

        Raises:
            ZeekInstallError: If the preference file cannot be written.
        """
        content = f"Package: {ZEEK_PACKAGE}\nPin: version {pinned_version}\nPin-Priority: 1001\n"
        try:
            APT_PREFERENCES_FILE.parent.mkdir(parents=True, exist_ok=True)
            if (
                APT_PREFERENCES_FILE.exists()
                and APT_PREFERENCES_FILE.read_text(encoding="utf-8") == content
            ):
                return
            temporary = APT_PREFERENCES_FILE.with_name(APT_PREFERENCES_FILE.name + ".tmp")
            temporary.write_text(content, encoding="utf-8")
            os.chmod(temporary, 0o644)
            os.replace(temporary, APT_PREFERENCES_FILE)
        except OSError as exc:
            raise ZeekInstallError(f"failed to write {APT_PREFERENCES_FILE}: {exc}") from exc

    def _ensure_pinned_available(self, pinned_version: str) -> None:
        """Refresh apt and verify that the pinned package version is available.

        Args:
            pinned_version: Exact package version to find.

        Raises:
            ZeekInstallError: If the cache cannot be refreshed or the version
                is unavailable.
        """
        try:
            apt.update()
        except (apt.PackageError, subprocess.CalledProcessError) as exc:
            raise ZeekInstallError(f"failed to update the apt cache: {exc}") from exc

        try:
            apt.DebianPackage.from_apt_cache(ZEEK_PACKAGE, pinned_version)
        except (apt.PackageNotFoundError, apt.PackageError) as exc:
            raise ZeekInstallError(
                f"{ZEEK_PACKAGE}={pinned_version} is not available from apt: {exc}"
            ) from exc

    def _install_pinned_package(self, pinned_version: str) -> None:
        """Stop Zeek and install the pinned package.

        Args:
            pinned_version: Exact package version to install.

        Raises:
            ZeekInstallError: If apt cannot install the package.
        """
        was_loaded = self._stop_target_for(
            "before package replacement",
            only_if_loaded=True,
            error=ZeekInstallError,
        )
        try:
            self._install_package(pinned_version)
        except ZeekError as exc:
            if was_loaded:
                self._restart_previous_target()
            raise ZeekInstallError(
                f"failed to install the {ZEEK_PACKAGE} package at {pinned_version}: {exc}"
            ) from exc

    def _install_package(self, pinned_version: str) -> None:
        """Install the exact pinned package version, allowing downgrades.

        The pin is authoritative even when the host has a newer package, so
        apt must be allowed to replace it. Keep dpkg's existing conffiles so
        reinstalling the pin does not prompt during a hook.

        Args:
            pinned_version: Exact package version to install.
        """
        _run(
            [
                APT_GET,
                "-y",
                "--allow-downgrades",
                "-o",
                "Dpkg::Options::=--force-confold",
                "install",
                f"{ZEEK_PACKAGE}={pinned_version}",
            ]
        )

    def _stop_target_for(
        self,
        reason: str,
        *,
        only_if_loaded: bool = False,
        error: type[ZeekError] = ZeekError,
    ) -> bool:
        """Stop the target, reporting which step required it.

        Args:
            reason: Short description used in the error message.
            only_if_loaded: Skip the stop when systemd has no loaded target.
            error: Exception class raised when the stop fails.

        Returns:
            ``True`` when a stop was attempted.

        Raises:
            ZeekError: If systemd cannot stop the target.
        """
        if only_if_loaded and not self.is_loaded():
            return False
        try:
            systemd.service_stop(ZEEK_TARGET)
        except systemd.SystemdError as exc:
            raise error(f"failed to stop {ZEEK_TARGET} {reason}: {exc}") from exc
        return True

    def _restart_previous_target(self) -> None:
        """Best-effort restart of the target after a failed replacement.

        The target was stopped before the replacement, so ``start`` reloads
        systemd and regenerates the units before starting it again.
        """
        try:
            self.start()
        except ZeekError:
            logger.exception("Failed to restart %s after a failed replacement", ZEEK_TARGET)

    def installed_version(self) -> str | None:
        """Return the installed ``zeek-core`` version.

        Returns:
            The installed version, or ``None`` when the package is missing.
        """
        try:
            package = apt.DebianPackage.from_installed_package(ZEEK_PACKAGE)
        except apt.PackageNotFoundError:
            return None
        return str(package.version)

    def _commit_config(self, content: str) -> bool:
        """Stop the target if loaded, replace zeek.conf atomically, then return
        whether the target was loaded.

        Args:
            content: Configuration content to commit.

        Returns:
            ``True`` when the target was loaded before the stop.

        Raises:
            ZeekConfigurationError: If the file cannot be staged, the target
                cannot be stopped, or the file cannot be replaced.
        """
        temporary = self._stage_config(content)
        try:
            was_loaded = self._stop_target_for(
                "before applying the configuration",
                only_if_loaded=True,
                error=ZeekConfigurationError,
            )
        except ZeekConfigurationError:
            self._discard_staged_config(temporary)
            raise

        try:
            os.replace(temporary, ZEEK_CONFIG_FILE)
        except OSError as exc:
            self._discard_staged_config(temporary)
            if was_loaded:
                try:
                    self.start()
                except ZeekError:
                    logger.exception("Failed to restart Zeek with the previous configuration")
            raise ZeekConfigurationError(f"failed to write {ZEEK_CONFIG_FILE}: {exc}") from exc
        return was_loaded

    def _read_config(self) -> str | None:
        """Read the live ``zeek.conf``.

        Returns:
            The file content, or ``None`` when it does not exist.

        Raises:
            ZeekConfigurationError: If the file cannot be read.
        """
        try:
            return ZEEK_CONFIG_FILE.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError) as exc:
            raise ZeekConfigurationError(f"failed to read {ZEEK_CONFIG_FILE}: {exc}") from exc

    @staticmethod
    def _plan_config(interfaces: list[str], current: str | None) -> ConfigChange | None:
        """Render the desired config and return the change, if any.

        Args:
            interfaces: Interfaces to monitor.
            current: Current ``zeek.conf`` content, or ``None`` if absent.

        Returns:
            The pending change, or ``None`` when the config already matches.
        """
        desired = render_zeek_config(interfaces)
        if desired == current:
            return None
        return ConfigChange(previous=current, desired=desired)

    def _rollback(self, change: ConfigChange) -> bool:
        """Best-effort restore of the config replaced by ``apply_config``.

        Returns:
            ``True`` when the previous config was restored and started.
        """
        if change.previous is None:
            logger.warning("Cannot restore previous zeek.conf: none existed")
            return False
        try:
            self._commit_config(change.previous)
        except ZeekError:
            logger.exception("Failed to restore the previous zeek.conf")
            return False
        try:
            self.start()
        except ZeekError:
            logger.exception("Failed to restart Zeek with the previous configuration")
            return False
        return True

    def apply_config(self, interfaces: list[str]) -> None:
        """Apply and start the requested configuration.

        If startup fails after a changed config was committed, restore the
        previous config and restart it best-effort before re-raising. A config
        that validates but cannot start is retried on the next reconcile, with
        the previous config running in the meantime.

        Args:
            interfaces: Interfaces to monitor.

        Raises:
            ZeekConfigurationError: If configuration or startup fails.
        """
        change = self._plan_config(interfaces, self._read_config())
        if change is not None:
            self._validate_config(change.desired)
            self._commit_config(change.desired)
        try:
            self.start()
        except ZeekError as exc:
            if change is not None and self._rollback(change):
                raise ZeekRollbackError(
                    "new configuration failed to start; previous configuration restored"
                ) from exc
            raise

    def start(self) -> None:
        """Ensure ``zeek.target`` and its wanted units are running.

        systemd is reloaded before starting an inactive target so a package
        upgrade or a hook that failed after stopping Zeek is recovered.

        Raises:
            ZeekConfigurationError: If systemd cannot start the target.
        """
        try:
            running = systemd.service_running(ZEEK_TARGET)
        except systemd.SystemdError:
            running = False

        reload_required = not running or not self.is_loaded() or self._need_daemon_reload()

        if reload_required:
            try:
                systemd.daemon_reload()
            except systemd.SystemdError as exc:
                raise ZeekConfigurationError(
                    f"failed to reload systemd for {ZEEK_TARGET}: {exc}"
                ) from exc

        self._reset_failed_units()
        try:
            systemd.service_start(ZEEK_TARGET)
        except systemd.SystemdError as exc:
            raise ZeekConfigurationError(f"failed to start {ZEEK_TARGET}: {exc}") from exc

    def is_loaded(self) -> bool:
        """Return whether systemd has a loaded ``zeek.target`` unit.

        Returns:
            ``True`` when ``zeek.target`` is known to systemd.
        """
        output = _run([SYSTEMCTL, "show", "--property=LoadState", ZEEK_TARGET]).strip()
        return output == "LoadState=loaded"

    def _need_daemon_reload(self) -> bool:
        """Return whether systemd reports pending unit changes."""
        try:
            output = _run(
                [
                    SYSTEMCTL,
                    "show",
                    "--property=NeedDaemonReload",
                    "--value",
                    ZEEK_TARGET,
                ]
            ).strip()
        except ZeekError:
            return True
        return output == "yes"

    def _reset_failed_units(self) -> None:
        """Clear failed state for generated Zeek units."""
        try:
            _run([SYSTEMCTL, "reset-failed", "zeek-*.service"])
        except ZeekError as exc:
            logger.warning("Failed to reset failed Zeek units: %s", exc)

    def _stage_config(self, content: str) -> Path:
        """Write ``zeek.conf`` beside the destination without replacing it.

        Args:
            content: Configuration content to write.

        Returns:
            Path to the staged temporary file.

        Raises:
            ZeekConfigurationError: If the file cannot be written.
        """
        temporary: Path | None = None
        try:
            ZEEK_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            temporary = ZEEK_CONFIG_FILE.with_name(ZEEK_CONFIG_FILE.name + ".tmp")
            temporary.write_text(content, encoding="utf-8")
            os.chmod(temporary, 0o644)
            return temporary
        except OSError as exc:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Failed to remove staged config %s", temporary)
            raise ZeekConfigurationError(f"failed to write {ZEEK_CONFIG_FILE}: {exc}") from exc

    def _discard_staged_config(self, path: Path) -> None:
        """Remove a staged config file after a failed apply."""
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Failed to remove staged config %s: %s", path, exc)

    def failed_services(self) -> list[str]:
        """Return the names of failed Zeek service units.

        ``zeek.target`` can stay active even when an individual worker has
        failed, so this check keeps an apparently active unit from hiding a
        broken capture process.

        Returns:
            Failed ``zeek-*.service`` unit names, or an empty list.

        Raises:
            ZeekError: If systemd cannot be queried.
        """
        output = _run(
            [
                SYSTEMCTL,
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "--no-pager",
                "zeek-*.service",
            ]
        )

        failed = []
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            if parts[1] != "loaded":
                continue
            if (
                parts[2] == "failed"
                or parts[3] == "failed"
                or (parts[2] == "activating" and parts[3] == "auto-restart")
            ):
                failed.append(parts[0])
        return failed

    def version(self) -> str | None:
        """Return the installed Zeek version.

        Returns:
            The version string, or ``None`` when it cannot be determined.
        """
        try:
            output = _run([str(ZEEK_PREFIX / "bin/zeek"), "--version"]).strip()
        except ZeekError:
            return None
        parts = output.split()
        return parts[-1] if parts else None

    def stop(self) -> None:
        """Stop the Zeek process group, raising ZeekError on failure."""
        self._stop_target_for("while stopping", only_if_loaded=True)

    def remove(self) -> None:
        """Stop Zeek and remove the charm-owned generator and config."""
        self.stop()
        for path in (ZEEK_SYSTEMD_GENERATOR_WRAPPER, ZEEK_CONFIG_FILE, APT_PREFERENCES_FILE):
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                raise ZeekError(f"failed to remove {path}: {exc}") from exc
        try:
            systemd.daemon_reload()
        except systemd.SystemdError as exc:
            logger.warning("Failed to reload systemd after removing the Zeek generator: %s", exc)

    def _ensure_ppa(self) -> None:
        """Configure the Zeek PPA with an embedded signing key.

        The key is written to ``/etc/apt/keyrings`` and referenced with
        ``signed-by``, so it is trusted only for the Zeek PPA instead of being
        added to apt's global trust store. The charm writes the source file
        itself, so apt (and Juju's apt proxy settings) handles all network
        access.

        Raises:
            ZeekInstallError: If the key, source file or supported Ubuntu
                release cannot be prepared.
        """
        codename = self._ubuntu_codename()
        if self._ppa_sources_valid(codename):
            return

        try:
            key = PPA_KEY_FILE.read_text(encoding="utf-8")
        except OSError as exc:
            raise ZeekInstallError(f"failed to read {PPA_KEY_FILE}: {exc}") from exc

        try:
            PPA_KEYRING.parent.mkdir(parents=True, exist_ok=True)
            temporary_key = PPA_KEYRING.with_name(PPA_KEYRING.name + ".tmp")
            temporary_key.write_text(key, encoding="utf-8")
            os.chmod(temporary_key, 0o644)
            os.replace(temporary_key, PPA_KEYRING)
        except OSError as exc:
            raise ZeekInstallError(f"failed to write {PPA_KEYRING}: {exc}") from exc

        sources = f"deb [signed-by={PPA_KEYRING}] {PPA_URI} {codename} main\n"
        try:
            temporary = PPA_SOURCES_FILE.with_name(PPA_SOURCES_FILE.name + ".tmp")
            temporary.write_text(sources, encoding="utf-8")
            os.chmod(temporary, 0o644)
            os.replace(temporary, PPA_SOURCES_FILE)
        except OSError as exc:
            raise ZeekInstallError(f"failed to write {PPA_SOURCES_FILE}: {exc}") from exc

    def _ppa_sources_valid(self, codename: str) -> bool:
        """Return whether the PPA source and keyring are already correct.

        Args:
            codename: Ubuntu codename for the PPA suite.

        Returns:
            ``True`` when the source file targets the right suite and keyring,
            and the keyring matches the embedded public key.
        """
        try:
            content = PPA_SOURCES_FILE.read_text(encoding="utf-8")
            keyring = PPA_KEYRING.read_text(encoding="utf-8")
            expected_key = PPA_KEY_FILE.read_text(encoding="utf-8")
        except OSError:
            return False
        expected_source = f"deb [signed-by={PPA_KEYRING}] {PPA_URI} {codename} main"
        return content.strip() == expected_source and keyring.strip() == expected_key.strip()

    def _ubuntu_codename(self) -> str:
        """Return the Ubuntu codename used for the PPA suite.

        Returns:
            One of ``noble`` or ``resolute``.

        Raises:
            ZeekInstallError: If the host is not a supported Ubuntu release.
        """
        try:
            release = platform.freedesktop_os_release()
        except OSError:
            release = {}
        codename = release.get("VERSION_CODENAME", "")
        if codename not in SUPPORTED_UBUNTU_CODENAMES:
            supported = ", ".join(sorted(SUPPORTED_UBUNTU_CODENAMES))
            raise ZeekInstallError(
                f"unsupported Ubuntu release for the Zeek PPA: {codename or 'unknown'} "
                f"(supported: {supported})"
            )
        return codename

    def _ensure_user_and_group(self) -> None:
        """Create the ``zeek`` system user and group when missing.

        Raises:
            ZeekInstallError: If the user or group cannot be created.
        """
        try:
            grp.getgrnam(ZEEK_GROUP)
        except KeyError:
            try:
                _run([GROUPADD, "--system", ZEEK_GROUP])
            except ZeekError as exc:
                raise ZeekInstallError(f"failed to create the {ZEEK_GROUP} group: {exc}") from exc

        try:
            pwd.getpwnam(ZEEK_USER)
        except KeyError:
            try:
                _run(
                    [
                        USERADD,
                        "--system",
                        "--gid",
                        ZEEK_GROUP,
                        "--home-dir",
                        str(ZEEK_PREFIX),
                        "--no-create-home",
                        "--shell",
                        "/usr/sbin/nologin",
                        ZEEK_USER,
                    ]
                )
            except ZeekError as exc:
                raise ZeekInstallError(f"failed to create the {ZEEK_USER} user: {exc}") from exc

    def _stage_generator_wrapper(self) -> Path | None:
        """Stage a wrapper that registers and configures the generator.

        The package installs ``zeek-systemd-generator`` under ``/opt/zeek/bin``
        but does not place it in a systemd generator directory, so systemd
        never runs it and ``zeek.target`` and its services do not exist. The
        wrapper registers the generator and passes ``--config`` with the
        charm-owned ``/etc/zeek/zeek.conf``.

        The wrapper is staged so the live generator can stay in place until
        the target has been stopped. This keeps a failed stop from losing the
        reload requirement on the next reconcile.

        Returns:
            Path to the staged wrapper, or ``None`` when the live wrapper is
            already current.
        """
        if not ZEEK_SYSTEMD_GENERATOR.exists():
            raise ZeekInstallError(f"Zeek systemd generator not found at {ZEEK_SYSTEMD_GENERATOR}")

        wrapper = (
            "#!/bin/sh\n"
            "# Managed by the zeek charm. Do not edit.\n"
            f'[ -f "{ZEEK_CONFIG_FILE}" ] || exit 0\n'
            f'exec "{ZEEK_SYSTEMD_GENERATOR}" --config "{ZEEK_CONFIG_FILE}" "$@"\n'
        )

        temporary: Path | None = None
        try:
            ZEEK_SYSTEMD_GENERATOR_WRAPPER.parent.mkdir(parents=True, exist_ok=True)
            if (
                not ZEEK_SYSTEMD_GENERATOR_WRAPPER.is_symlink()
                and ZEEK_SYSTEMD_GENERATOR_WRAPPER.exists()
            ):
                try:
                    current = ZEEK_SYSTEMD_GENERATOR_WRAPPER.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    current = None
                executable = os.access(ZEEK_SYSTEMD_GENERATOR_WRAPPER, os.X_OK)
                if current == wrapper and executable:
                    return None
            temporary = ZEEK_SYSTEMD_GENERATOR_WRAPPER.with_name(
                ZEEK_SYSTEMD_GENERATOR_WRAPPER.name + ".tmp"
            )
            temporary.write_text(wrapper, encoding="utf-8")
            os.chmod(temporary, 0o700)
            return temporary
        except OSError as exc:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Failed to remove staged wrapper %s", temporary)
            raise ZeekInstallError(
                f"failed to write {ZEEK_SYSTEMD_GENERATOR_WRAPPER}: {exc}"
            ) from exc

    def _ensure_directories(self) -> None:
        """Create the Zeek spool directory and log symlink.

        Zeek's logger writes its live log files into its working directory.
        That directory is exposed at ``/var/log/zeek`` through a symlink as a
        stable host path.

        The spool directory stays root-owned so the unprivileged Zeek user
        cannot replace its subdirectories with symlinks. The generator creates
        and owns the individual logger, queue, and archive directories when the
        target starts.

        Raises:
            ZeekConfigurationError: If the log directory cannot be prepared.
        """
        try:
            ZEEK_SPOOL_DIR.mkdir(parents=True, exist_ok=True)
            # Zeek needs execute permission to traverse the root-owned spool.
            os.chmod(ZEEK_SPOOL_DIR, 0o755)  # noqa: S103  # nosec B103
        except OSError as exc:
            raise ZeekConfigurationError(f"failed to prepare Zeek directories: {exc}") from exc

        try:
            if ZEEK_LOG_DIR.is_symlink():
                if ZEEK_LOG_DIR.resolve() == ZEEK_LOGGER_DIR.resolve():
                    return
                ZEEK_LOG_DIR.unlink()
            elif ZEEK_LOG_DIR.exists():
                if any(ZEEK_LOG_DIR.iterdir()):
                    raise ZeekConfigurationError(
                        f"{ZEEK_LOG_DIR} already exists and is not empty; refusing to replace it"
                    )
                ZEEK_LOG_DIR.rmdir()
            ZEEK_LOG_DIR.symlink_to(ZEEK_LOGGER_DIR, target_is_directory=True)
        except OSError as exc:
            raise ZeekConfigurationError(f"failed to prepare {ZEEK_LOG_DIR}: {exc}") from exc

    def _validate_config(self, content: str) -> None:
        """Validate ``zeek.conf`` with the upstream systemd generator.

        The generator parses the same file systemd will use and exits non-zero
        if any option or section is invalid. Generation happens in a temporary
        directory so the live configuration and units are untouched.

        Args:
            content: Rendered ``zeek.conf`` content.

        Raises:
            ZeekConfigurationError: If the generator rejects the configuration
                or the candidate file cannot be written.
        """
        try:
            with tempfile.TemporaryDirectory(prefix="zeek-charm-") as temporary_dir:
                candidate = Path(temporary_dir) / "zeek.conf"
                candidate.write_text(content, encoding="utf-8")
                _run(
                    [
                        str(ZEEK_SYSTEMD_GENERATOR),
                        "--config",
                        str(candidate),
                        temporary_dir,
                    ]
                )
        except ZeekError as exc:
            raise ZeekConfigurationError(f"invalid zeek.conf: {exc}") from exc
        except OSError as exc:
            raise ZeekConfigurationError(f"failed to validate zeek.conf: {exc}") from exc
