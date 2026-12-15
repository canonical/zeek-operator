# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Exceptions raised while managing the Zeek workload."""

from __future__ import annotations


class ZeekError(Exception):
    """Base error for Zeek workload failures."""


class ZeekInvalidConfigError(ZeekError):
    """Raised when the user-provided configuration is invalid."""


class ZeekCommandTimeoutError(ZeekError):
    """Raised when a host command exceeds its timeout."""


class ZeekInstallError(ZeekError):
    """Raised when Zeek cannot be installed or prepared."""


class ZeekServiceError(ZeekError):
    """Raised when the Zeek service or its configuration cannot be managed."""
