from __future__ import annotations

from typing import Iterable

import tldextract

from domain_sweep.models import Candidate

# Base public-suffix embutida (sem rede).
_extract = tldextract.TLDExtract(suffix_list_urls=())


def _to_unicode(domain: str) -> str:
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def to_registrable(host: str) -> str | None:
    """Devolve o eTLD+1 em unicode, ou None se inválido/sem sufixo público."""
    h = host.strip().lower()
    if h.startswith("*."):
        h = h[2:]
    h = h.rstrip(".").strip()
    if not h or any(ch.isspace() for ch in h):
        return None
    ext = _extract(h)
    if not ext.domain or not ext.suffix:
        return None
    return _to_unicode(f"{ext.domain}.{ext.suffix}")


def dedupe_roots(candidates: Iterable[Candidate]) -> dict[str, list[str]]:
    """Mapeia domínio-raiz -> fontes únicas, na ordem da primeira aparição."""
    roots: dict[str, list[str]] = {}
    for c in candidates:
        root = to_registrable(c.host)
        if root is None:
            continue
        sources = roots.setdefault(root, [])
        if c.source not in sources:
            sources.append(c.source)
    return roots
