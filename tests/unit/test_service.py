# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for Zeek workload configuration and lifecycle."""

import logging
from pathlib import Path

import pytest

import helpers
import zeek


@pytest.mark.parametrize(
    ("running", "loaded", "need_reload", "expected"),
    [
        (False, True, False, ["reload", "reset", "start"]),
        (True, False, False, ["reload", "reset", "start"]),
        (True, True, False, ["reset", "start"]),
        (True, True, True, ["reload", "reset", "start"]),
    ],
)
def test_start_reload_decision(
    monkeypatch: pytest.MonkeyPatch,
    running: bool,
    loaded: bool,
    need_reload: bool,
    expected: list[str],
) -> None:
    """
    arrange: A target in a given running, loaded and generated-unit state.
    act: Ensure the workload is running.
    assert: systemd reloads only when needed before starting the target.
    """
    calls: list[str] = []
    monkeypatch.setattr(zeek.systemd, "service_running", lambda _name: running)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: loaded)
    monkeypatch.setattr(zeek.ZeekWorkload, "_need_daemon_reload", lambda _self: need_reload)
    monkeypatch.setattr(
        zeek.ZeekWorkload, "_reset_failed_units", lambda _self: calls.append("reset")
    )
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: calls.append("reload"))

    def service_start(_name: str) -> bool:
        calls.append("start")
        return True

    monkeypatch.setattr(zeek.systemd, "service_start", service_start)

    zeek.ZeekWorkload().start()

    assert calls == expected


def test_start_raises_when_daemon_reload_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: An inactive target whose systemd reload fails.
    act: Ensure the workload is running.
    assert: A configuration error is raised.
    """
    monkeypatch.setattr(zeek.systemd, "service_running", lambda _name: False)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_need_daemon_reload", lambda _self: False)

    def fail() -> None:
        raise zeek.systemd.SystemdError("reload failed")

    monkeypatch.setattr(zeek.systemd, "daemon_reload", fail)

    with pytest.raises(zeek.ZeekServiceError, match="failed to reload systemd"):
        zeek.ZeekWorkload().start()


def test_start_raises_when_target_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A target that systemd cannot start.
    act: Ensure the workload is running.
    assert: A configuration error is raised.
    """
    monkeypatch.setattr(zeek.systemd, "service_running", lambda _name: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_need_daemon_reload", lambda _self: False)
    monkeypatch.setattr(zeek.ZeekWorkload, "_reset_failed_units", lambda _self: None)

    def fail_start(_name: str) -> None:
        raise zeek.systemd.SystemdError("start failed")

    monkeypatch.setattr(zeek.systemd, "service_start", fail_start)

    with pytest.raises(zeek.ZeekServiceError, match="failed to start"):
        zeek.ZeekWorkload().start()


def test_need_daemon_reload_reads_systemd(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: systemd reporting pending and current unit state.
    act: Check whether a daemon reload is needed.
    assert: Only the yes value requests a reload.
    """
    monkeypatch.setattr(zeek, "_run", lambda _command: "yes\n")
    assert zeek.ZeekWorkload()._need_daemon_reload() is True

    monkeypatch.setattr(zeek, "_run", lambda _command: "no\n")
    assert zeek.ZeekWorkload()._need_daemon_reload() is False

    def fail(_command: list[str]) -> str:
        raise zeek.ZeekError("systemctl failed")

    monkeypatch.setattr(zeek, "_run", fail)
    assert zeek.ZeekWorkload()._need_daemon_reload() is True


def test_remove_deletes_wrapper_and_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, config_file: Path
) -> None:
    """
    arrange: A deployed unit with a generator wrapper and config.
    act: Remove the workload.
    assert: Both charm-owned files are deleted and systemd is reloaded.
    """
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("wrapper")
    config_file.write_text("config")
    pin_file = tmp_path / "zeek-charm.pref"
    pin_file.write_text("pin")
    mount_file = tmp_path / "var-log-zeek.mount"
    mount_file.write_text("mount")
    reloads: list[bool] = []
    commands: list[list[str]] = []
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek, "APT_PREFERENCES_FILE", pin_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek.ZeekWorkload, "stop", lambda _self: None)

    def run(command: list[str]) -> str:
        commands.append(command)
        return ""

    monkeypatch.setattr(zeek, "_run", run)
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: reloads.append(True))

    zeek.ZeekWorkload().remove()

    assert not wrapper.exists()
    assert not config_file.exists()
    assert not pin_file.exists()
    assert not mount_file.exists()
    assert commands == [[zeek.SYSTEMCTL, "disable", "--now", "var-log-zeek.mount"]]
    assert reloads == [True]


def test_failed_services_ignores_not_found_units(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: systemd output with a failed loaded unit and a stale not-found unit.
    act: Check for failed services.
    assert: Only the loaded failed unit is reported.
    """
    output = (
        "zeek-worker-eth0@1.service loaded failed failed Worker\n"
        "zeek-worker-eth1@1.service not-found failed failed Worker\n"
        "zeek-worker-eth2@1.service loaded activating auto-restart Worker\n"
    )
    monkeypatch.setattr(zeek, "_run", lambda _command: output)

    assert zeek.ZeekWorkload().failed_services() == [
        "zeek-worker-eth0@1.service",
        "zeek-worker-eth2@1.service",
    ]


def test_is_loaded_uses_load_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: systemd reporting loaded and not-found targets.
    act: Check whether the target is loaded.
    assert: Only the loaded state is accepted.
    """
    monkeypatch.setattr(zeek, "_run", lambda _command: "LoadState=loaded\n")
    assert zeek.ZeekWorkload().is_loaded() is True

    monkeypatch.setattr(zeek, "_run", lambda _command: "LoadState=not-found\n")
    assert zeek.ZeekWorkload().is_loaded() is False


def test_plan_config_returns_none_for_current_config() -> None:
    """
    arrange: A desired config that already matches the live file.
    act: Plan the configuration.
    assert: No change is returned.
    """
    desired = helpers.render_zeek_config(["eth0"])

    assert zeek.ZeekWorkload._plan_config(["eth0"], desired) is None


def test_plan_config_returns_desired_config() -> None:
    """
    arrange: A live config different from the desired one.
    act: Plan the configuration.
    assert: The desired content is returned.
    """
    desired = zeek.ZeekWorkload._plan_config(["eth0"], "old config\n")

    assert desired == helpers.render_zeek_config(["eth0"])


def test_apply_config_raises_when_config_cannot_be_read(config_file: Path) -> None:
    """
    arrange: A config path that is a directory, so reading it fails.
    act: Apply an interface configuration.
    assert: A configuration error is raised before Zeek is touched.
    """
    config_file.mkdir()

    with pytest.raises(zeek.ZeekServiceError, match="failed to read"):
        zeek.ZeekWorkload().apply_config(["eth0"])


def test_apply_config_stages_before_stopping_and_starts(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A loaded workload with an existing config.
    act: Apply an interface twice.
    assert: The candidate is staged before Zeek stops, and the second call
        only starts the already-current config.
    """
    original = "original config\n"
    config_file.write_text(original)
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(
        zeek.ZeekWorkload,
        "_validate_config",
        lambda _self, _content: calls.append("validate"),
    )

    def stop(_name: str) -> None:
        calls.append("stop")
        assert config_file.read_text() == original
        assert config_file.with_name(config_file.name + ".tmp").exists()

    monkeypatch.setattr(zeek.systemd, "service_stop", stop)
    monkeypatch.setattr(zeek.ZeekWorkload, "start", lambda _self: calls.append("start"))

    workload = zeek.ZeekWorkload()
    assert workload.apply_config(["eth0"]) is True
    assert config_file.read_text() == helpers.render_zeek_config(["eth0"])
    assert calls == ["validate", "stop", "start"]

    calls.clear()
    assert workload.apply_config(["eth0"]) is False
    assert calls == []


def test_apply_config_keeps_old_config_when_staging_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A loaded workload whose staged file cannot be made readable.
    act: Apply an interface configuration.
    assert: Zeek is not stopped or started and the old config remains.
    """
    original = "original config\n"
    config_file.write_text(original)
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))
    monkeypatch.setattr(zeek.ZeekWorkload, "start", lambda _self: calls.append("start"))

    def fail_chmod(*_args: object, **_kwargs: object) -> None:
        raise OSError("chmod failed")

    monkeypatch.setattr(zeek.os, "chmod", fail_chmod)

    with pytest.raises(zeek.ZeekServiceError, match="failed to write"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert calls == []
    assert config_file.read_text() == original
    assert not config_file.with_name(config_file.name + ".tmp").exists()


@pytest.mark.parametrize("restart_fails", [False, True])
def test_apply_config_restarts_old_config_when_commit_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path, restart_fails: bool
) -> None:
    """
    arrange: A loaded workload whose staged config cannot be committed.
    act: Apply an interface configuration.
    assert: The old config remains and the old workload is restarted.
    """
    original = "original config\n"
    config_file.write_text(original)
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def start(_self: zeek.ZeekWorkload) -> None:
        calls.append("start")
        if restart_fails:
            raise zeek.ZeekServiceError("start failed")

    monkeypatch.setattr(zeek.ZeekWorkload, "start", start)

    def fail_replace(_source: Path, _target: Path) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(zeek.os, "replace", fail_replace)

    with pytest.raises(zeek.ZeekServiceError, match="failed to write"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert config_file.read_text() == original
    assert calls == ["stop", "start"]
    assert not config_file.with_name(config_file.name + ".tmp").exists()


def test_apply_config_keeps_old_config_when_stop_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A loaded workload whose target cannot be stopped.
    act: Apply an interface configuration.
    assert: The staged file is discarded and the old config remains.
    """
    original = "original config\n"
    config_file.write_text(original)
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)

    def fail_stop(_name: str) -> None:
        raise zeek.systemd.SystemdError("stop failed")

    monkeypatch.setattr(zeek.systemd, "service_stop", fail_stop)

    with pytest.raises(zeek.ZeekServiceError, match="failed to stop"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert config_file.read_text() == original
    assert not config_file.with_name(config_file.name + ".tmp").exists()


def test_apply_config_keeps_running_workload_when_validation_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A running workload whose new configuration is invalid.
    act: Apply an interface configuration.
    assert: The error is raised before Zeek is stopped or the file is written.
    """
    calls: list[str] = []
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def fail(_self: zeek.ZeekWorkload, _content: str) -> None:
        calls.append("validate")
        raise zeek.ZeekServiceError("invalid zeek.conf")

    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", fail)

    with pytest.raises(zeek.ZeekServiceError, match=r"invalid zeek\.conf"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert calls == ["validate"]
    assert not config_file.exists()


def test_apply_config_keeps_new_config_when_start_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A host with no previous config whose start fails.
    act: Apply the configuration.
    assert: The new config stays live and no rollback is attempted.
    """
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: False)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def fail_start(_self: zeek.ZeekWorkload) -> None:
        raise zeek.ZeekServiceError("start failed")

    monkeypatch.setattr(zeek.ZeekWorkload, "start", fail_start)

    with pytest.raises(zeek.ZeekServiceError, match="start failed"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert config_file.read_text() == helpers.render_zeek_config(["eth0"])
    assert calls == []


def test_validate_config_passes_candidate_to_generator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    arrange: A generator path and a rendered configuration.
    act: Validate the configuration.
    assert: The generator receives --config and a temporary candidate file.
    """
    generator = tmp_path / "zeek-systemd-generator"
    commands: list[list[str]] = []

    def run(command: list[str]) -> str:
        commands.append(command)
        candidate = Path(command[2])
        assert candidate.name == "zeek.conf"
        assert candidate.read_text(encoding="utf-8") == "rendered"
        return ""

    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR", generator)
    monkeypatch.setattr(zeek, "_run", run)

    zeek.ZeekWorkload()._validate_config("rendered")

    assert len(commands) == 1
    assert commands[0][0] == str(generator)
    assert commands[0][1] == "--config"
    assert Path(commands[0][3]) == Path(commands[0][2]).parent


def test_validate_config_wraps_generator_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A generator that rejects the configuration.
    act: Validate the configuration.
    assert: The failure is reported as a configuration error.
    """

    def fail(_command: list[str]) -> str:
        raise zeek.ZeekError("command failed")

    monkeypatch.setattr(zeek, "_run", fail)

    with pytest.raises(zeek.ZeekServiceError, match=r"invalid zeek\.conf: command failed"):
        zeek.ZeekWorkload()._validate_config("rendered")


def test_validate_config_wraps_temporary_file_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A temporary directory that cannot be created.
    act: Validate the configuration.
    assert: The failure is reported as a configuration error.
    """

    def fail(*_args: object, **_kwargs: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(zeek.tempfile, "TemporaryDirectory", fail)

    with pytest.raises(zeek.ZeekServiceError, match=r"failed to validate zeek\.conf"):
        zeek.ZeekWorkload()._validate_config("rendered")


def test_stop_raises_when_service_stop_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A loaded target whose systemd stop fails.
    act: Stop the workload.
    assert: The failure is raised instead of swallowed.
    """
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)

    def fail(_name: str) -> None:
        raise zeek.systemd.SystemdError("stop failed")

    monkeypatch.setattr(zeek.systemd, "service_stop", fail)

    with pytest.raises(zeek.ZeekError, match="failed to stop"):
        zeek.ZeekWorkload().stop()


def test_stop_skips_when_target_not_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: A host with no loaded target.
    act: Stop the workload.
    assert: systemd stop is not called.
    """
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: False)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    zeek.ZeekWorkload().stop()

    assert calls == []


def test_remove_keeps_files_when_stop_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, config_file: Path
) -> None:
    """
    arrange: A deployed unit whose stop fails during removal.
    act: Remove the workload.
    assert: The error is raised and the charm-owned files remain.
    """
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("wrapper")
    config_file.write_text("config")
    pin_file = tmp_path / "zeek-charm.pref"
    pin_file.write_text("pin")
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek, "APT_PREFERENCES_FILE", pin_file)

    def fail(_self: zeek.ZeekWorkload) -> None:
        raise zeek.ZeekError("stop failed")

    monkeypatch.setattr(zeek.ZeekWorkload, "stop", fail)

    with pytest.raises(zeek.ZeekError, match="stop failed"):
        zeek.ZeekWorkload().remove()

    assert wrapper.exists()
    assert config_file.exists()
    assert pin_file.exists()


def test_failed_services_propagates_systemctl_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A failed systemctl query.
    act: Inspect failed services.
    assert: The error is propagated instead of reported as healthy.
    """

    def fail(_command: list[str]) -> str:
        raise zeek.ZeekError("systemctl failed")

    monkeypatch.setattr(zeek, "_run", fail)

    with pytest.raises(zeek.ZeekServiceError, match="failed to query Zeek services"):
        zeek.ZeekWorkload().failed_services()


def test_apply_config_keeps_new_config_when_loaded_target_start_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A loaded target with an old config whose new start fails.
    act: Apply the configuration.
    assert: The new config stays live, the target is stopped, and the old
        config is not restarted.
    """
    config_file.write_text("original config\n")
    calls: list[str] = []
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def fail_start(_self: zeek.ZeekWorkload) -> None:
        raise zeek.ZeekServiceError("start failed")

    monkeypatch.setattr(zeek.ZeekWorkload, "start", fail_start)

    with pytest.raises(zeek.ZeekServiceError, match="start failed"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert config_file.read_text() == helpers.render_zeek_config(["eth0"])
    assert calls == ["stop"]


def test_failed_services_flags_bad_setting_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: systemd units in bad-setting and error load states.
    act: Check for failed services.
    assert: Both units are reported as failed.
    """
    output = (
        "zeek-worker-eth0@1.service bad-setting failed failed Worker\n"
        "zeek-worker-eth1@1.service error failed failed Worker\n"
    )
    monkeypatch.setattr(zeek, "_run", lambda _command: output)

    assert zeek.ZeekWorkload().failed_services() == [
        "zeek-worker-eth0@1.service",
        "zeek-worker-eth1@1.service",
    ]


def test_remove_logs_unlink_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    config_file: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    arrange: A generator wrapper path that cannot be unlinked.
    act: Remove the workload.
    assert: The failure is logged and the remaining files are still deleted.
    """
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.mkdir()
    config_file.write_text("config")
    pin_file = tmp_path / "zeek-charm.pref"
    pin_file.write_text("pin")
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek, "APT_PREFERENCES_FILE", pin_file)
    monkeypatch.setattr(zeek.ZeekWorkload, "stop", lambda _self: None)
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: None)

    with caplog.at_level(logging.WARNING):
        zeek.ZeekWorkload().remove()

    assert "Failed to remove" in caplog.text
    assert wrapper.is_dir()
    assert not config_file.exists()
    assert not pin_file.exists()


def test_failed_services_reports_missing_masked_and_inactive_workers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: A masked worker, an inactive worker and a missing worker.
    act: Check the expected workers for three interfaces.
    assert: All three are reported as unhealthy.
    """
    output = (
        "zeek-worker-eth0@1.service masked inactive dead Worker\n"
        "zeek-worker-eth1@1.service loaded inactive dead Worker\n"
    )
    monkeypatch.setattr(zeek, "_run", lambda _command: output)

    assert zeek.ZeekWorkload().failed_services(["eth0", "eth1", "eth2"]) == [
        "zeek-worker-eth0@1.service",
        "zeek-worker-eth1@1.service",
        "zeek-worker-eth2@1.service",
    ]


def test_failed_services_accepts_active_and_starting_workers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: One active worker and one still starting.
    act: Check the expected workers.
    assert: Neither is reported.
    """
    output = (
        "zeek-worker-eth0@1.service loaded active running Worker\n"
        "zeek-worker-eth1@1.service loaded activating start Worker\n"
    )
    monkeypatch.setattr(zeek, "_run", lambda _command: output)

    assert zeek.ZeekWorkload().failed_services(["eth0", "eth1"]) == []


def test_metrics_endpoints_use_sequential_ports_and_safe_names() -> None:
    """
    arrange: Two monitored interfaces, one with a dot in its name.
    act: Build cos-agent scrape configurations.
    assert: Processes get consecutive ports, job names are safe, and labels
        keep the original interface name.
    """
    endpoints = zeek.metrics_endpoints(["eth0.100", "eth1"])

    by_job = {endpoint["job_name"]: endpoint for endpoint in endpoints}
    assert set(by_job) == {
        "zeek_manager",
        "zeek_logger",
        "zeek_proxy",
        "zeek_worker_eth0_100",
        "zeek_worker_eth1",
    }

    def target(job: str) -> str:
        return by_job[job]["static_configs"][0]["targets"][0]

    assert target("zeek_manager") == "localhost:9991"
    assert target("zeek_logger") == "localhost:9992"
    assert target("zeek_proxy") == "localhost:9993"
    assert target("zeek_worker_eth0_100") == "localhost:9994"
    assert target("zeek_worker_eth1") == "localhost:9995"


def test_remove_warns_when_mount_disable_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    config_file: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    arrange: A deployed unit whose mount unit cannot be stopped.
    act: Remove the workload.
    assert: The failure is logged and the remaining files are still deleted.
    """
    wrapper = tmp_path / "zeek-systemd-generator"
    wrapper.write_text("wrapper")
    config_file.write_text("config")
    pin_file = tmp_path / "zeek-charm.pref"
    pin_file.write_text("pin")
    mount_file = tmp_path / "var-log-zeek.mount"
    mount_file.write_text("mount")
    monkeypatch.setattr(zeek, "ZEEK_SYSTEMD_GENERATOR_WRAPPER", wrapper)
    monkeypatch.setattr(zeek, "APT_PREFERENCES_FILE", pin_file)
    monkeypatch.setattr(zeek, "ZEEK_LOG_MOUNT_FILE", mount_file)
    monkeypatch.setattr(zeek.ZeekWorkload, "stop", lambda _self: None)

    def fail(_command: list[str]) -> str:
        raise zeek.ZeekError("disable failed")

    monkeypatch.setattr(zeek, "_run", fail)
    monkeypatch.setattr(zeek.systemd, "daemon_reload", lambda: None)

    with caplog.at_level(logging.WARNING):
        zeek.ZeekWorkload().remove()

    assert "Failed to stop var-log-zeek.mount" in caplog.text
    assert not wrapper.exists()
    assert not config_file.exists()
    assert not pin_file.exists()
    assert not mount_file.exists()
