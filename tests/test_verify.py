import asyncwhois
import dns.resolver
import pytest
import whoisit
from whoisit.errors import QueryError, ResourceDoesNotExist, UnsupportedError

from domain_sweep import verify
from domain_sweep.verify import check_registration, resolve_dns


@pytest.fixture(autouse=True)
def _bootstrapped(monkeypatch):
    monkeypatch.setattr(whoisit, "is_bootstrapped", lambda: True)


def _rdap(monkeypatch, result=None, exc=None):
    async def fake(domain, **kw):
        if exc:
            raise exc
        return result

    monkeypatch.setattr(whoisit, "domain_async", fake)


def _whois(monkeypatch, result=None, exc=None):
    async def fake(domain, **kw):
        if exc:
            raise exc
        return result

    monkeypatch.setattr(asyncwhois, "aio_whois", fake)


async def test_registration_rdap_hit(monkeypatch):
    _rdap(monkeypatch, result={"name": "example.com"})
    r = await check_registration("example.com")
    assert (r.registered, r.via) == (True, "rdap")


async def test_registration_rdap_404_is_definitive_not_registered(monkeypatch):
    _rdap(monkeypatch, exc=ResourceDoesNotExist("nf"))
    _whois(monkeypatch, exc=AssertionError("must not be called"))
    r = await check_registration("free-domain.com")
    assert (r.registered, r.via) == (False, "rdap")


async def test_registration_no_rdap_falls_back_to_whois(monkeypatch):
    _rdap(monkeypatch, exc=UnsupportedError("no rdap for tld"))
    _whois(monkeypatch, result=("raw whois text", {"domain_name": "x.com.br", "registrar": None}))
    r = await check_registration("x.com.br")
    assert (r.registered, r.via) == (True, "whois")


async def test_registration_whois_not_found_is_false(monkeypatch):
    _rdap(monkeypatch, exc=UnsupportedError("no rdap"))
    _whois(monkeypatch, exc=asyncwhois.errors.NotFoundError("nf"))
    r = await check_registration("livre.com.br")
    assert (r.registered, r.via) == (False, "whois")


async def test_registration_indeterminate(monkeypatch):
    _rdap(monkeypatch, exc=QueryError("boom", 500))
    _whois(monkeypatch, exc=asyncwhois.errors.QueryError("timeout"))
    r = await check_registration("example.com")
    assert (r.registered, r.via) == (None, "none")


async def test_registration_rdap_down_whois_unknown_is_none(monkeypatch):
    _rdap(monkeypatch, exc=OSError("network"))
    _whois(monkeypatch, result=("", {}))
    r = await check_registration("example.com")
    assert (r.registered, r.via) == (None, "none")


class FakeAnswer(list):
    pass


class FakeResolver:
    def __init__(self, nxdomain=False, records=None):
        self.nxdomain = nxdomain
        self.records = records or {}

    async def resolve(self, host, rtype):
        if self.nxdomain:
            raise dns.resolver.NXDOMAIN()
        if rtype not in self.records:
            raise dns.resolver.NoAnswer()
        return [FakeRdata(x) for x in self.records[rtype]]


class FakeRdata:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


async def test_resolve_dns_nxdomain_is_empty(monkeypatch):
    info = await resolve_dns("naoexiste.exemplo", resolver=FakeResolver(nxdomain=True))
    assert info.resolves is False and info.a == []


async def test_resolve_dns_collects_records():
    r = FakeResolver(records={"A": ["1.2.3.4"], "NS": ["ns1.x."], "MX": ["10 mx.x."]})
    info = await resolve_dns("x.com", resolver=r)
    assert info.resolves is True
    assert (info.a, info.aaaa, info.ns, info.mx) == (["1.2.3.4"], [], ["ns1.x."], ["10 mx.x."])


async def test_resolve_dns_never_raises():
    class Boom:
        async def resolve(self, host, rtype):
            raise RuntimeError("x")

    info = await resolve_dns("x.com", resolver=Boom())
    assert info.resolves is False


_NONE_KEYS = {k: None for k in ("domain_name", "registrar", "creation_date", "expiration_date", "status")}


async def test_whois_all_keys_none_is_indeterminate(monkeypatch):
    _rdap(monkeypatch, exc=UnsupportedError("no rdap"))
    _whois(monkeypatch, result=("Some unrecognised reply", dict(_NONE_KEYS)))
    r = await check_registration("x.com.br")
    assert (r.registered, r.via) == (None, "none")


async def test_whois_populated_creation_date_is_registered(monkeypatch):
    import datetime

    _rdap(monkeypatch, exc=UnsupportedError("no rdap"))
    _whois(monkeypatch, result=("text", {**_NONE_KEYS, "creation_date": datetime.datetime(2020, 1, 1)}))
    r = await check_registration("x.com.br")
    assert (r.registered, r.via) == (True, "whois")


async def test_whois_rate_limit_banner_is_indeterminate(monkeypatch):
    _rdap(monkeypatch, exc=UnsupportedError("no rdap"))
    _whois(monkeypatch, result=("WHOIS query limit exceeded. Try later.", dict(_NONE_KEYS)))
    r = await check_registration("x.com.br")
    assert (r.registered, r.via) == (None, "none")
