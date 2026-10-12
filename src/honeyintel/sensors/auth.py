"""Login policy shared by the SSH and Telnet sensors.

A small, configurable fraction of logins "succeeds" so that the honeypot can
observe post-login behaviour in the fake shell. Once a credential pair has
been accepted it keeps working (attackers frequently log back in with
credentials they "found", often from a different IP), which keeps the
illusion consistent.
"""

from __future__ import annotations

import random
from collections import OrderedDict


class LoginPolicy:
    """Decide whether a login attempt succeeds."""

    def __init__(
        self,
        success_rate: float,
        min_failed_before_success: int = 0,
        accepted_credentials: list[str] | None = None,
        rng: random.Random | None = None,
        max_remembered: int = 10_000,
    ) -> None:
        self.success_rate = success_rate
        self.min_failed = max(0, min_failed_before_success)
        self._rng = rng or random.Random()
        self._static: set[tuple[str, str]] = set()
        for cred in accepted_credentials or []:
            user, _, password = cred.partition(":")
            self._static.add((user, password))
        self._remembered: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._max_remembered = max_remembered
        # Failures per source IP across connections: many bots try one password per
        # connection, so a per-connection counter alone would never let them in.
        self._ip_failures: OrderedDict[str, int] = OrderedDict()

    def _record_failure(self, ip: str | None) -> None:
        if ip is None:
            return
        self._ip_failures[ip] = self._ip_failures.get(ip, 0) + 1
        self._ip_failures.move_to_end(ip)
        if len(self._ip_failures) > self._max_remembered:
            self._ip_failures.popitem(last=False)

    def decide(self, username: str, password: str, failed_so_far: int, ip: str | None = None) -> bool:
        """Return ``True`` if this attempt should be accepted.

        Args:
            username: attempted username.
            password: attempted password.
            failed_so_far: failed attempts already made on this connection.
            ip: source IP; failures are also counted per IP across connections.
        """
        pair = (username, password)
        if pair in self._static or pair in self._remembered:
            return True
        failed = max(failed_so_far, self._ip_failures.get(ip, 0) if ip else 0)
        if username and failed >= self.min_failed and self._rng.random() < self.success_rate:
            self._remembered[pair] = None
            if len(self._remembered) > self._max_remembered:
                self._remembered.popitem(last=False)
            return True
        self._record_failure(ip)
        return False
