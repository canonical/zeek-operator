# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Exceptions raised while managing the Zeek workload."""

from __future__ import annotations


class ZeekError(Exception):
    """Base error for Zeek workload failures."""


class ZeekInstallError(ZeekError):
    """Raised when Zeek cannot be installed or prepared."""


class ZeekConfigurationError(ZeekError):
    """Raised when the Zeek configuration cannot be applied."""


class ZeekRollbackError(ZeekConfigurationError):
    """Raised when a new config failed but the previous one was restored."""
