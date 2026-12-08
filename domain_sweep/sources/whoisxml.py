"""WhoisXML Domains & Subdomains Discovery source (opt-in, paid; keyword 'contains').

- ``WhoisxmlDiscovery`` (DiscoverySource, name ``whoisxml``): registrable DOMAINS
  whose name contains the keyword (``domains.include`` ``*kw*``, ~1 credit/req).
- ``whoisxml_subdomains(cfg, keyword)``: SUBDOMAIN hostnames whose label contains
  the keyword (``subdomains.include`` ``*kw*``, ~10 credits/req).

Honest by construction: no key, an HTTP/transport error, or stopping at the page
budget while more pages remain all yield ``truncated=True`` (never a silent zero),
and nothing raises out of the call.
"""
from __future__ import annotations

import httpx

from domain_sweep.config import Config
from domain_sweep.models import Candidate, SourceHit, SourceResult

_ENDPOINT = "https://domains-subdomains-discovery.whoisxmlapi.com/api/v2"


def _make_client() -> httpx.AsyncClient:  # indirection so tests can inject a MockTransport
    return httpx.AsyncClient(timeout=60)


def _extract(data: dict, primary: str) -> list[str]:
    """Pull host/domain names from the (undocumented) response, tolerant of shape."""
    raw = data.get(primary)
    if raw is None:
        raw = data.get("domainsList") or data.get("subdomainsList") or data.get("domains")
    out: list[str] = []
    for d in raw or []:
        if isinstance(d, str):
            out.append(d)
        elif isinstance(d, dict):
            name = d.get("domainName") or d.get("domain") or d.get("name")
            if name:
                out.append(name)
    return out


async def _query(cfg: Config, keyword: str, *, name: str, field: str, list_key: str) -> SourceResult:
    key = cfg.whoisxml_api_key
    if not key:
        return SourceResult(
            [],
            SourceHit(name, 0, truncated=True,
                      error="sem API key (defina DOMAIN_SWEEP_WHOISXML_API_KEY)"),
        )
    hosts: list[str] = []
    truncated = False
    error: str | None = None
    try:
        async with _make_client() as client:
            search_after = None
            for _ in range(max(1, cfg.whoisxml_max_pages)):
                body: dict = {"apiKey": key, field: {"include": [f"*{keyword}*"]}}
                if search_after:
                    body["searchAfter"] = search_after
                resp = await client.post(_ENDPOINT, json=body)
                resp.raise_for_status()
                data = resp.json()
                page = _extract(data, list_key)
                hosts.extend(page)
                search_after = data.get("nextPageSearchAfter")
                if not search_after or not page:
                    break
            else:
                if search_after:  # exhausted the page budget with more still available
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
    return SourceResult(
        [Candidate(h, name) for h in uniq],
        SourceHit(name, len(uniq), truncated=truncated, error=error),
    )


class WhoisxmlDiscovery:
    name = "whoisxml"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def discover(self, keyword: str) -> SourceResult:
        return await _query(
            self.cfg, keyword, name=self.name, field="domains", list_key="domainsList"
        )


async def whoisxml_subdomains(cfg: Config, keyword: str) -> SourceResult:
    """Subdomain hostnames whose label contains the keyword (~10 credits/req)."""
    return await _query(
        cfg, keyword, name="whoisxml-sub", field="subdomains", list_key="subdomainsList"
    )
