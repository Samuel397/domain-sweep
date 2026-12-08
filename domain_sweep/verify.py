"""Verification: is a domain registered (RDAP, WHOIS fallback) and does it resolve (DNS).

Principle: an error or an unknown is never reported as "not registered".
"""
from __future__ import annotations

import asyncio

import asyncwhois
import dns.asyncresolver
import whoisit
from whoisit.errors import ResourceDoesNotExist

from domain_sweep.models import DnsInfo, RegistrationInfo

_bootstrap_lock = asyncio.Lock()


async def _ensure_bootstrapped() -> None:
    """Fetch IANA RDAP bootstrap data at most once (network)."""
    if whoisit.is_bootstrapped():
        return
    async with _bootstrap_lock:
        if not whoisit.is_bootstrapped():
            await whoisit.bootstrap_async(overrides=True)


async def _rdap(domain: str) -> RegistrationInfo | None:
    """Definitive answer from RDAP, or None when RDAP cannot tell.

    - data returned            -> registered
    - ResourceDoesNotExist     -> definitively not registered (HTTP 404)
    - anything else (UnsupportedError = TLD without RDAP, BootstrapError,
      QueryError/rate limit/5xx, network) -> None, so WHOIS is tried.
    """
    try:
        await _ensure_bootstrapped()
        data = await whoisit.domain_async(domain)
    except ResourceDoesNotExist:
        return RegistrationInfo(registered=False, via="rdap")
    except Exception:
        return None
    if data:
        return RegistrationInfo(registered=True, via="rdap")
    return None


_POSITIVE_KEYS = ("domain_name", "registrar", "creation_date", "expiration_date")


def _has_registration_signal(parsed) -> bool:
    """True only if a registration field is actually populated (parsers emit all keys as None)."""
    if not isinstance(parsed, dict):
        return False
    for k in _POSITIVE_KEYS:
        v = parsed.get(k)
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        if isinstance(v, (list, tuple, set)) and not v:
            continue
        return True
    return False


async def _whois(domain: str) -> RegistrationInfo | None:
    try:
        text, parsed = await asyncwhois.aio_whois(domain)
    except asyncwhois.errors.NotFoundError:
        return RegistrationInfo(registered=False, via="whois")
    except Exception:
        return None
    if _has_registration_signal(parsed):
        return RegistrationInfo(registered=True, via="whois")
    return None


async def check_registration(domain: str) -> RegistrationInfo:
    return (
        await _rdap(domain)
        or await _whois(domain)
        or RegistrationInfo(registered=None, via="none")
    )


async def _query(resolver, host: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(host, rtype)
        return [r.to_text() for r in answer]
    except Exception:
        return []


async def resolve_dns(host: str, *, resolver=None) -> DnsInfo:
    try:
        resolver = resolver or dns.asyncresolver.Resolver()
        a, aaaa, ns, mx = await asyncio.gather(
            *(_query(resolver, host, t) for t in ("A", "AAAA", "NS", "MX"))
        )
    except Exception:
        return DnsInfo(resolves=False)
    return DnsInfo(resolves=bool(a or aaaa), a=a, aaaa=aaaa, ns=ns, mx=mx)
