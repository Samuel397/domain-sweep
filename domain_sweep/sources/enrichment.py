"""Free, domain-indexed enrichment sources. Best-effort: any error -> []."""
from __future__ import annotations

import httpx

from domain_sweep.config import Config


def _clean(domain: str, names) -> list[str]:
    suffix = "." + domain.lower()
    out: dict[str, None] = {}
    for n in names:
        n = str(n).strip().lower().lstrip("*.")
        if n.endswith(suffix):
            out.setdefault(n, None)
    return list(out)


async def otx_subdomains(domain: str, cfg: Config) -> list[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
            r = await c.get(url)
            r.raise_for_status()
            data = r.json()
        return _clean(domain, (e.get("hostname", "") for e in data.get("passive_dns", [])))
    except Exception:
        return []


async def hackertarget_subdomains(domain: str, cfg: Config) -> list[str]:
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
            r = await c.get("https://api.hackertarget.com/hostsearch/", params={"q": domain})
            r.raise_for_status()
            text = r.text
        if text.lower().startswith("error"):
            return []
        return _clean(domain, (ln.split(",")[0] for ln in text.splitlines() if ln))
    except Exception:
        return []
