"""WhoisXML Domains & Subdomains Discovery source (opt-in, paid; keyword 'contains').

Finds registered domains whose name CONTAINS the keyword, via the WhoisXML
Domains & Subdomains Discovery API (wildcard ``*keyword*``). Needs an API key
(``cfg.whoisxml_api_key`` / env ``DOMAIN_SWEEP_WHOISXML_API_KEY``).

Honest by construction: no key, an HTTP/transport error, or stopping at the
page cap while more pages remain all yield ``truncated=True`` (never a silent
zero), and the source never raises out of ``discover``.
"""
from __future__ import annotations

import httpx

from domain_sweep.config import Config
from domain_sweep.models import Candidate, SourceHit, SourceResult

_ENDPOINT = "https://domains-subdomains-discovery.whoisxmlapi.com/api/v2"


def _make_client() -> httpx.AsyncClient:  # indirection so tests can inject a MockTransport
    return httpx.AsyncClient(timeout=60)


def _extract_domains(data: dict) -> list[str]:
    """Pull domain names from the (undocumented) response, tolerant of shape."""
    raw = data.get("domainsList")
    if raw is None:
        raw = data.get("domains")
    out: list[str] = []
    for d in raw or []:
        if isinstance(d, str):
            out.append(d)
        elif isinstance(d, dict):
            name = d.get("domainName") or d.get("domain") or d.get("name")
            if name:
                out.append(name)
    return out


class WhoisxmlDiscovery:
    name = "whoisxml"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def discover(self, keyword: str) -> SourceResult:
        key = self.cfg.whoisxml_api_key
        if not key:
            return SourceResult(
                [],
                SourceHit(
                    self.name, 0, truncated=True,
                    error="sem API key (defina DOMAIN_SWEEP_WHOISXML_API_KEY)",
                ),
            )
        hosts: list[str] = []
        truncated = False
        error: str | None = None
        try:
            async with _make_client() as client:
                search_after = None
                for _ in range(max(1, self.cfg.whoisxml_max_pages)):
                    body: dict = {"apiKey": key, "domains": {"include": [f"*{keyword}*"]}}
                    if search_after:
                        body["searchAfter"] = search_after
                    resp = await client.post(_ENDPOINT, json=body)
                    resp.raise_for_status()
                    data = resp.json()
                    page = _extract_domains(data)
                    hosts.extend(page)
                    search_after = data.get("nextPageSearchAfter")
                    if not search_after or not page:
                        break
                else:
                    # exhausted the page budget while the API still had more
                    if search_after:
                        truncated = True
        except Exception as e:  # never crash the pipeline; surface as an honest error
            error = f"{type(e).__name__}: {e}"
            truncated = True
        seen: set[str] = set()
        uniq: list[str] = []
        for h in hosts:
            if h not in seen:
                seen.add(h)
                uniq.append(h)
        candidates = [Candidate(h, self.name) for h in uniq]
        return SourceResult(
            candidates, SourceHit(self.name, len(candidates), truncated=truncated, error=error)
        )
