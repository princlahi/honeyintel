"""Rule interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding


class Rule(ABC):
    """A deterministic detection over a :class:`DetectionContext`.

    Class attributes document the rule for the README detection table and the
    dashboard: ``rule_id``, ``name``, ``category``, ``techniques`` (every
    ATT&CK ID the rule can emit) and ``summary`` (what it catches and why).
    """

    rule_id: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[str]
    techniques: ClassVar[tuple[str, ...]]
    summary: ClassVar[str]

    @abstractmethod
    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return findings for the loaded events."""
