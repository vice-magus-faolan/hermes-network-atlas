# SPDX-License-Identifier: GPL-3.0-or-later
"""Authored validation diagnostics; unexpected exceptions are never reflected."""
from __future__ import annotations

import re
import sqlite3

BATCH_ID = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"


class StoreError(ValueError):
    """Local store layout/schema is unusable; never an invalid caller argument."""


class UpgradeRequiredError(StoreError):
    """Supported historical store requires a deliberate local operator upgrade."""

    diagnostic = ("store: schema upgrade required; back up the database, coordinate compatible readers/writers, "
                  "stop all writers, then run hermes network-atlas upgrade-store --writers-stopped")


class BoundsError(ValueError):
    """A complete answer exceeds a configured limit; the stored evidence itself is not invalid."""


class ReceiptError(ValueError):
    """A saved reconciliation receipt is invalid. Names only its own run, never what it contains."""

    def __init__(self, batch_id: str):
        super().__init__("invalid stored application")
        self.batch_id = batch_id

    @property
    def diagnostic(self) -> str | None:
        """None unless the ID has the form that Atlas generates; a store could hold any text there."""
        if not isinstance(self.batch_id, str) or re.fullmatch(BATCH_ID, self.batch_id) is None:
            return None
        return f"atlas state: the saved reconciliation receipt of batch_id {self.batch_id} is invalid; check that run"


class RequestError(ValueError):
    """A code-authored field/reason, never exception text or a caller's value.

    Only validators may construct this with static text or code-owned field names.
    Library, transport and storage exceptions must not be converted using str(exc).
    """

    def __init__(self, diagnostic: str):
        super().__init__(diagnostic)
        self.diagnostic = diagnostic


def error_message(error: BaseException) -> str:
    """Keep infrastructure/state failures distinct from correctable request errors."""
    if isinstance(error, RequestError):
        return error.diagnostic
    if isinstance(error, UpgradeRequiredError):
        return error.diagnostic
    if isinstance(error, ReceiptError) and error.diagnostic:
        return error.diagnostic
    if isinstance(error, (sqlite3.Error, StoreError)):
        return "store: database operation failed; check availability and compatible schema"
    if isinstance(error, OSError):
        return "local I/O: operation failed; check store/export access and available space"
    return "atlas state or bounds: operation failed; check stored evidence and configured limits"
