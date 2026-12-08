"""Salesforce Experience Cloud / Sites portal recon (AUTHORIZED targets only).

Probes ``https://<label>.my.site.com/`` (prod) and
``https://<label>--<sb>.sandbox.my.site.com/`` (sandboxes). A live org answers 2xx
(often after a redirect to a login path) with a real ``<title>``; a non-provisioned
label answers 502 with a tiny, title-less body. The baseline is learned at runtime by
probing a random non-existent label, and a candidate is "live" only when it differs
materially from it. Honest + never-crash: transport errors are recorded
(status=None, live=False), a 5xx is retried once, everything shares one rate limiter.
"""
from __future__ import annotations

import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from domain_sweep.config import Config
from domain_sweep.ratelimit import HostLimiter

SF_SANDBOXES = ["uat", "full", "dev", "qa", "staging", "sit", "hml", "test", "partial", "developer"]
SF_PATHS = ["/", "/s/", "/vforcesite/login", "/login"]
_GENERIC = ("hospital", "grupo", "clinica", "banco", "instituto")
_LIMITER_KEY = "salesforce"
SF_SITE_PREFIXES = ["s", "customer", "portal", "community", "partners", "login",
                    "help", "atendimento", "cliente", "suporte"]
SF_TIMEOUT = 15.0
_MIN_BODY = 3000  # live portals are >= ~5KB; dead baseline is ~1.9KB


@dataclass
class SfHit:
    brand: str
    label: str
    kind: str  # "prod" | "sandbox:<sb>" | "legacy"
    url: str
    status: int | None
    final_url: str | None
    title: str | None
    classification: str
    live: bool
    site_urls: list[str] = field(default_factory=list)


def _make_client() -> httpx.AsyncClient:  # indirection so tests can inject a MockTransport
    return httpx.AsyncClient(timeout=SF_TIMEOUT, follow_redirects=True)


def _ascii_lower(s: str) -> str:
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()


def brand_to_labels(brand: str) -> list[str]:
    """Candidate Salesforce my-domain labels for a brand (bounded, deduped, ordered)."""
    words = [w for w in re.split(r"[^a-z0-9]+", _ascii_lower(brand)) if w]
    if not words:
        return []
    out = ["".join(words)]
    if len(words) > 1 and re.search(r"\s", brand.strip()):
        out.append("".join(w[0] for w in words))          # acronym
        out.append("-".join(words))                        # hyphen-joined
        if words[0] in _GENERIC:
            out.append("".join(words[1:]))                 # drop leading generic word
    elif len(words) > 1:
        out.append("-".join(words))
    seen: set[str] = set()
    return [x for x in out if x and not (x in seen or seen.add(x))]


@dataclass
class _Probe:
    status: int | None
    size: int
    title: str | None
    final_url: str | None
    error: bool = False
    text: str = ""


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


async def _get(client: httpx.AsyncClient, limiter: HostLimiter, url: str) -> _Probe:
    async def once() -> _Probe:
        try:
            r = await limiter.run(_LIMITER_KEY, lambda: client.get(url))
        except Exception:  # never raise out of the sweep
            return _Probe(None, 0, None, None, error=True)
        text = r.text if r.content else ""
        m = _TITLE_RE.search(text)
        title = re.sub(r"\s+", " ", m.group(1)).strip() or None if m else None
        return _Probe(r.status_code, len(r.content), title, str(r.url), text=text)

    p = await once()
    if p.error or (p.status is not None and p.status >= 500):  # transient? retry once
        p = await once()
    return p


def _differs(p: _Probe, base: _Probe | None) -> bool:
    """True when p is a real portal response, materially different from the baseline."""
    if p.status is None or not (200 <= p.status < 400) or not p.title:
        return False
    if base is not None and base.status is not None and not base.error:
        if p.status == base.status and p.title == base.title and \
                abs(p.size - base.size) <= max(50, 0.05 * base.size):
            return False  # wildcard: indistinguishable from the non-existent baseline
    return p.size >= _MIN_BODY


def _classify(final_url: str | None, title: str | None) -> str:
    path = urlsplit(final_url or "").path.lower()
    t = (title or "").lower()
    if "/login" in path or t.startswith("login") or "log in" in t:
        return "login"
    if "/s/" in path or path.endswith("/s"):
        return "experience-site"
    if "/vforcesite" in path or "/apex/" in path:
        return "visualforce"
    return "portal"


_PREFIX_RE = re.compile(r'["\']pathPrefix["\']\s*:\s*["\']/?([A-Za-z0-9_-]+)\s*["\']')
_SITE_REF_RE = re.compile(r"/([A-Za-z0-9_-]+)/s/")


def _prefixes_from_html(text: str) -> list[str]:
    """Site path prefixes advertised by the page (pathPrefix config, /<x>/s/ refs)."""
    out: list[str] = []
    for rx in (_PREFIX_RE, _SITE_REF_RE):
        for m in rx.finditer(text or ""):
            v = m.group(1)
            if v and v.lower() not in ("sfsites", "resource") and v not in out:
                out.append(v)
    return out


def _site_path(prefix: str) -> str:
    return "/s/" if prefix == "s" else f"/{prefix}/s/"


async def _find_sites(client, limiter, host, root: _Probe, label_candidates) -> list[str]:
    """Real Experience sites: 2xx + title + big body, and not the root/login page."""
    parsed = _prefixes_from_html(root.text)
    prefixes = parsed or list(dict.fromkeys([*label_candidates, *SF_SITE_PREFIXES]))
    found: list[str] = []
    for pre in prefixes:
        url = f"https://{host}{_site_path(pre)}"
        q = await _get(client, limiter, url)
        if q.status is None or not (200 <= q.status < 300) or not q.title or q.size < _MIN_BODY:
            continue
        if _classify(q.final_url, q.title) == "login":
            continue
        if q.title == root.title and abs(q.size - root.size) <= max(50, 0.05 * root.size):
            continue  # same page as the org root / login
        if url not in found:
            found.append(url)
    return found


def _hosts(label: str, sandboxes, include_legacy: bool) -> list[tuple[str, str]]:
    hosts = [("prod", f"{label}.my.site.com")]
    hosts += [(f"sandbox:{sb}", f"{label}--{sb}.sandbox.my.site.com") for sb in sandboxes]
    if include_legacy:
        hosts.append(("legacy", f"{label}.force.com"))
    return hosts


async def probe_salesforce(brands, cfg: Config, *, sandboxes=SF_SANDBOXES, paths=("/",),
                           include_legacy: bool = False) -> list[SfHit]:
    hits: list[SfHit] = []
    limiter = HostLimiter(cfg.per_host_rate, cfg.per_host_concurrency)
    extra = [p for p in paths if p != "/"]
    try:
        async with _make_client() as client:
            rnd = "zz" + secrets.token_hex(6)
            baselines: dict[str, _Probe] = {}
            probe_sb = (sandboxes[0] if sandboxes else "uat")
            for kind, host in _hosts(rnd, [probe_sb], include_legacy):
                kind_key = "sandbox" if kind.startswith("sandbox") else kind
                baselines[kind_key] = await _get(client, limiter, f"https://{host}/")
            seen_hosts: set[str] = set()
            for brand in brands:
                for label in brand_to_labels(brand):
                    for kind, host in _hosts(label, sandboxes, include_legacy):
                        if host in seen_hosts:
                            continue
                        seen_hosts.add(host)
                        url = f"https://{host}/"
                        p = await _get(client, limiter, url)
                        base = baselines.get("sandbox" if kind.startswith("sandbox") else kind)
                        live = _differs(p, base)
                        cls = _classify(p.final_url, p.title) if live else "portal"
                        sites: list[str] = []
                        if live:
                            sites = await _find_sites(client, limiter, host, p,
                                                      brand_to_labels(brand))
                            if sites:
                                cls = "experience-site"
                        if live and cls == "portal":
                            for path in extra:
                                q = await _get(client, limiter, f"https://{host}{path}")
                                if _differs(q, None):
                                    c2 = _classify(q.final_url, q.title)
                                    if c2 != "portal":
                                        cls = c2
                                        break
                        hits.append(SfHit(brand, label, kind, url, p.status, p.final_url,
                                          p.title, cls, live, sites))
    except Exception:  # last-resort guard: return what we have, never crash
        pass
    return hits
