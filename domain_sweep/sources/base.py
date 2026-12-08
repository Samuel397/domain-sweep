from __future__ import annotations

from typing import Protocol

from domain_sweep.models import SourceResult


class DiscoverySource(Protocol):
    name: str

    async def discover(self, keyword: str) -> SourceResult: ...
