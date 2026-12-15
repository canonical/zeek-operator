# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for Zeek workload configuration and lifecycle."""

from pathlib import Path

import pytest

import helpers
import zeek


@pytest.mark.parametrize(
    ("running", "loaded", "need_reload", "expected"),
    [
        (False, True, False, ["reload", "reset", "start"]),
        (False, False, False, ["reload", "reset", "start"]),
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
    workload.apply_config(["eth0"])
    assert config_file.read_text() == helpers.render_zeek_config(["eth0"])
    assert calls == ["validate", "stop", "start"]

    calls.clear()
    workload.apply_config(["eth0"])
    assert calls == ["start"]


def test_apply_config_restores_previous_config_when_start_fails(
    monkeypatch: pytest.MonkeyPatch, config_file: Path
) -> None:
    """
    arrange: A changed config whose first start fails.
    act: Apply the configuration.
    assert: The previous config is restored and started before the error.
    """
    original = "original config\n"
    config_file.write_text(original)
    calls: list[str] = []
    original_replace = zeek.os.replace
    start_count = 0
    monkeypatch.setattr(zeek.ZeekWorkload, "is_loaded", lambda _self: True)
    monkeypatch.setattr(zeek.ZeekWorkload, "_validate_config", lambda _self, _content: None)
    monkeypatch.setattr(zeek.systemd, "service_stop", lambda _name: calls.append("stop"))

    def start(_self: zeek.ZeekWorkload) -> None:
        nonlocal start_count
        start_count += 1
        calls.append("start")
        if start_count == 1:
            raise zeek.ZeekConfigurationError("start failed")

    monkeypatch.setattr(zeek.ZeekWorkload, "start", start)

    def replace(source: Path, target: Path) -> None:
        calls.append("replace")
        original_replace(source, target)

    monkeypatch.setattr(zeek.os, "replace", replace)

    with pytest.raises(zeek.ZeekRollbackError, match="previous configuration restored"):
        zeek.ZeekWorkload().apply_config(["eth0"])

    assert config_file.read_text() == original
    assert calls == ["stop", "replace", "start", "stop", "replace", "start"]
