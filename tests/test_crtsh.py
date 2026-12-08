import httpx
import psycopg
import pytest

from domain_sweep.config import Config
from domain_sweep.sources import crtsh
from domain_sweep.sources.crtsh import CrtShHttp, CrtShPostgres, crtsh_discover

cfg = Config(retry_attempts=1)


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(crtsh, "_HTTP_5XX_BASE_DELAY_S", 0)


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    async def fetchall(self):
        return [(r,) for r in self._rows]


class FakePg:
    def __init__(self):
        self.rows = []
        self.raise_timeout = False
        self.connect_error = None
        self.executed = []
        self.closed = False

    async def connect(self, conninfo, **kw):
        if self.connect_error:
            raise self.connect_error
        return self

    async def execute(self, sql, params=None):
        self.executed.append((sql, params))
        if "SELECT" in sql and self.raise_timeout:
            raise psycopg.errors.QueryCanceled("statement timeout")
        return FakeCursor(self.rows)

    async def close(self):
        self.closed = True


@pytest.fixture
def fake_pg(monkeypatch):
    f = FakePg()
    monkeypatch.setattr(crtsh.psycopg.AsyncConnection, "connect", f.connect)
    return f


def _http(monkeypatch, handler):
    real = httpx.AsyncClient

    def factory(*a, **kw):
        kw["transport"] = httpx.MockTransport(handler)
        return real(*a, **kw)

    monkeypatch.setattr(crtsh.httpx, "AsyncClient", factory)


async def test_pg_parses_name_values(fake_pg):
    fake_pg.rows = ["a.exemplo.com", "*.exemplo.com"]
    res = await CrtShPostgres(cfg).discover("exemplo")
    assert {c.host for c in res.candidates} == {"a.exemplo.com", "*.exemplo.com"}
    assert res.hit.truncated is False
    assert res.hit.source == "crtsh_pg" and res.hit.count == 2
    assert fake_pg.closed


async def test_pg_keyword_is_bound_parameter(fake_pg):
    kw = "x'; DROP TABLE t;--"
    await CrtShPostgres(cfg).discover(kw)
    sql, params = [e for e in fake_pg.executed if "SELECT" in e[0]][0]
    assert kw not in sql
    assert params == (f"%{kw}%",)
    assert any("statement_timeout" in e[0] for e in fake_pg.executed)


async def test_pg_timeout_marks_truncated(fake_pg):
    fake_pg.raise_timeout = True
    res = await CrtShPostgres(cfg).discover("consulta")
    assert res.hit.truncated is True and res.hit.error == "timeout"


async def test_http_splits_newlines(monkeypatch):
    _http(monkeypatch, lambda req: httpx.Response(
        200, json=[{"name_value": "a.x.com\nb.x.com"}, {"name_value": "a.x.com"}]))
    res = await CrtShHttp(cfg).discover("x")
    assert {c.host for c in res.candidates} == {"a.x.com", "b.x.com"}
    assert res.hit.truncated is False and res.hit.source == "crtsh_http"


async def test_http_fallback_used_when_pg_down(fake_pg, monkeypatch):
    fake_pg.connect_error = psycopg.OperationalError("refused")
    _http(monkeypatch, lambda req: httpx.Response(200, json=[{"name_value": "z.kw.com"}]))
    res = await crtsh_discover("kw", cfg)
    assert [c.host for c in res.candidates] == ["z.kw.com"]
    assert res.hit.source == "crtsh_http"


async def test_discover_clean_pg_is_trusted(fake_pg):
    fake_pg.rows = []
    res = await crtsh_discover("kw", cfg)
    assert res.hit.source == "crtsh_pg" and res.hit.truncated is False and res.hit.count == 0


async def test_pg_timeout_falls_back_to_http_truncated(fake_pg, monkeypatch):
    fake_pg.raise_timeout = True
    _http(monkeypatch, lambda req: httpx.Response(200, json=[{"name_value": "z.kw.com"}]))
    res = await crtsh_discover("kw", cfg)
    assert [c.host for c in res.candidates] == ["z.kw.com"]
    assert res.hit.source == "crtsh_http" and res.hit.truncated is True and res.hit.error


async def test_pg_timeout_plus_empty_http_is_indeterminate(fake_pg, monkeypatch):
    fake_pg.raise_timeout = True
    _http(monkeypatch, lambda req: httpx.Response(200, json=[]))
    res = await crtsh_discover("kw", cfg)
    assert res.hit.count == 0 and res.hit.truncated is True
    assert res.hit.error == "crtsh incompleto/indeterminado"


async def test_http_5xx_does_not_raise(fake_pg, monkeypatch):
    fake_pg.raise_timeout = True
    _http(monkeypatch, lambda req: httpx.Response(502))
    res = await crtsh_discover("kw", cfg)
    assert res.candidates == [] and res.hit.truncated is True and "502" in res.hit.error


async def test_pg_down_and_http_5xx_does_not_raise(fake_pg, monkeypatch):
    fake_pg.connect_error = psycopg.OperationalError("refused")
    _http(monkeypatch, lambda req: httpx.Response(502))
    res = await crtsh_discover("kw", cfg)
    assert res.hit.error and res.hit.truncated is True


async def test_pg_down_plus_empty_http_is_indeterminate(fake_pg, monkeypatch):
    fake_pg.connect_error = psycopg.OperationalError("refused")
    _http(monkeypatch, lambda req: httpx.Response(200, json=[]))
    res = await crtsh_discover("kw", cfg)
    assert res.hit.count == 0 and res.hit.truncated is True
    assert res.hit.error == "crtsh incompleto/indeterminado"


async def test_http_object_body_does_not_raise(fake_pg, monkeypatch):
    fake_pg.raise_timeout = True
    _http(monkeypatch, lambda req: httpx.Response(200, json={"error": "x"}))
    res = await crtsh_discover("kw", cfg)
    assert res.candidates == [] and res.hit.truncated is True and res.hit.error


async def test_http_non_dict_items_ignored(monkeypatch):
    _http(monkeypatch, lambda req: httpx.Response(200, json=["a", {"name_value": "q.x.com"}]))
    res = await CrtShHttp(cfg).discover("x")
    assert [c.host for c in res.candidates] == ["q.x.com"]


@pytest.mark.parametrize("code", [502, 503, 504])
async def test_http_5xx_retried_then_errored_truncated(fake_pg, monkeypatch, code):
    fake_pg.raise_timeout = True
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        return httpx.Response(code)

    _http(monkeypatch, handler)
    res = await crtsh_discover("kw", cfg)
    assert n["c"] == crtsh._HTTP_5XX_ATTEMPTS == 3
    assert res.candidates == [] and res.hit.truncated is True and str(code) in res.hit.error


async def test_http_5xx_recovers_on_retry(monkeypatch):
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        if n["c"] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json=[{"name_value": "a.x.com"}])

    _http(monkeypatch, handler)
    res = await CrtShHttp(cfg).discover("x")
    assert n["c"] == 3
    assert [c.host for c in res.candidates] == ["a.x.com"] and res.hit.truncated is False


async def test_http_non_transient_status_not_retried(fake_pg, monkeypatch):
    fake_pg.raise_timeout = True
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        return httpx.Response(500)

    _http(monkeypatch, handler)
    res = await crtsh_discover("kw", cfg)
    assert n["c"] == 1 and res.hit.truncated is True and res.hit.error


async def test_http_empty_200_not_retried(monkeypatch):
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        return httpx.Response(200, json=[])

    _http(monkeypatch, handler)
    res = await CrtShHttp(cfg).discover("x")
    assert n["c"] == 1 and res.candidates == []
