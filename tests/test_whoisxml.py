import httpx
import pytest

from domain_sweep import config
from domain_sweep.sources import whoisxml


def _cfg(key="K", max_pages=3):
    c = config.Config()
    c.whoisxml_api_key = key
    c.whoisxml_max_pages = max_pages
    return c


def _inject(monkeypatch, handler):
    monkeypatch.setattr(
        whoisxml, "_make_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=5),
    )


async def test_no_key_is_truncated_error():
    res = await whoisxml.WhoisxmlDiscovery(_cfg(key=None)).discover("acme")
    assert res.candidates == []
    assert res.hit.truncated is True and res.hit.error


async def test_single_page_complete(monkeypatch):
    _inject(monkeypatch, lambda req: httpx.Response(200, json={"domainsList": ["acme.com", "acme.net"]}))
    res = await whoisxml.WhoisxmlDiscovery(_cfg()).discover("acme")
    assert [c.host for c in res.candidates] == ["acme.com", "acme.net"]
    assert res.hit.truncated is False and res.hit.count == 2 and res.hit.error is None


async def test_paginates_and_dedups(monkeypatch):
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(200, json={"domainsList": ["a.com", "b.com"], "nextPageSearchAfter": "X"})
        return httpx.Response(200, json={"domainsList": ["b.com", "c.com"]})

    _inject(monkeypatch, handler)
    res = await whoisxml.WhoisxmlDiscovery(_cfg()).discover("x")
    assert [c.host for c in res.candidates] == ["a.com", "b.com", "c.com"]
    assert res.hit.truncated is False


async def test_page_cap_marks_truncated(monkeypatch):
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        return httpx.Response(200, json={"domainsList": [f"d{calls['n']}.com"], "nextPageSearchAfter": "MORE"})

    _inject(monkeypatch, handler)
    res = await whoisxml.WhoisxmlDiscovery(_cfg(max_pages=2)).discover("x")
    assert res.hit.truncated is True  # stopped at the page budget with more remaining
    assert calls["n"] == 2


async def test_http_error_does_not_raise(monkeypatch):
    _inject(monkeypatch, lambda req: httpx.Response(401, json={"messages": ["bad key"]}))
    res = await whoisxml.WhoisxmlDiscovery(_cfg()).discover("x")
    assert res.candidates == []
    assert res.hit.truncated is True and res.hit.error
