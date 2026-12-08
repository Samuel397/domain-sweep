"""crt.sh discovery: Postgres primary, HTTP JSON fallback."""
from __future__ import annotations

import asyncio
import selectors
import sys

import httpx
import psycopg

from domain_sweep.config import Config
from domain_sweep.models import Candidate, SourceHit, SourceResult
from domain_sweep.ratelimit import HostLimiter, with_retry

_CONNINFO = "host=crt.sh port=5432 dbname=certwatch user=guest"
_QUERY = "SELECT DISTINCT name_value FROM certificate_and_identities WHERE name_value ILIKE %s"
_PG_RETRY = (psycopg.OperationalError, OSError)
_HTTP_RETRY = (httpx.TransportError,)
_TRANSIENT_5XX = (502, 503, 504)
_HTTP_5XX_ATTEMPTS = 3
_HTTP_5XX_BASE_DELAY_S = 0.5  # backoff 0.5s, 1s => <= 1.5s added when fully down


class _Transient5xx(httpx.HTTPStatusError):
    """crt.sh 502/503/504: retried a bounded number of times, then surfaces as HTTPStatusError."""

_limiter: HostLimiter | None = None


def _get_limiter(cfg: Config) -> HostLimiter:
    global _limiter
    if _limiter is None:
        _limiter = HostLimiter(cfg.per_host_rate, cfg.per_host_concurrency)
    return _limiter


def _candidates(values, source: str) -> list[Candidate]:
    seen: dict[str, None] = {}
    for v in values:
        for name in str(v).split("\n"):
            name = name.strip()
            if name:
                seen.setdefault(name, None)
    return [Candidate(host=h, source=source) for h in seen]


class CrtShPostgres:
    name = "crtsh_pg"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def _query(self, keyword: str) -> SourceResult:
        conn = await psycopg.AsyncConnection.connect(
            _CONNINFO, autocommit=True, connect_timeout=int(max(1, self.cfg.crtsh_pg_timeout_s))
        )
        try:
            ms = int(self.cfg.crtsh_pg_timeout_s * 1000)
            await conn.execute(f"SET statement_timeout = {ms}")  # ms is an int we computed
            try:
                cur = await conn.execute(_QUERY, (f"%{keyword}%",))
                rows = await cur.fetchall()
            except psycopg.errors.QueryCanceled:
                return SourceResult([], SourceHit(self.name, 0, truncated=True, error="timeout"))
        finally:
            await conn.close()
        cands = _candidates((r[0] for r in rows), self.name)
        return SourceResult(cands, SourceHit(self.name, len(cands)))

    async def _query_compat(self, keyword: str) -> SourceResult:
        # psycopg async cannot run on Windows' default ProactorEventLoop: run the
        # query on a private selector loop in a worker thread instead.
        if sys.platform == "win32" and not isinstance(
            asyncio.get_running_loop(), asyncio.SelectorEventLoop
        ):
            def _run() -> SourceResult:
                loop = asyncio.SelectorEventLoop(selectors.SelectSelector())
                try:
                    asyncio.set_event_loop(loop)
                    return loop.run_until_complete(self._query(keyword))
                finally:
                    asyncio.set_event_loop(None)
                    loop.close()

            return await asyncio.to_thread(_run)
        return await self._query(keyword)

    async def discover(self, keyword: str) -> SourceResult:
        # Connection failures propagate (caller falls back to HTTP); a server-side
        # timeout is returned as a truncated result.
        return await _get_limiter(self.cfg).run(
            "crt.sh",
            lambda: with_retry(
                lambda: self._query_compat(keyword),
                attempts=self.cfg.retry_attempts,
                retry_on=_PG_RETRY,
            ),
        )


class CrtShHttp:
    name = "crtsh_http"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def _fetch(self, keyword: str):
        return await with_retry(
            lambda: self._fetch_once(keyword),
            attempts=_HTTP_5XX_ATTEMPTS,
            base_delay=_HTTP_5XX_BASE_DELAY_S,
            retry_on=(_Transient5xx,),
        )

    async def _fetch_once(self, keyword: str):
        async with httpx.AsyncClient(timeout=60, follow_redirects=True) as client:
            resp = await client.get(
                "https://crt.sh/", params={"q": f"%{keyword}%", "output": "json"}
            )
            if resp.status_code in _TRANSIENT_5XX:
                raise _Transient5xx(
                    f"crt.sh HTTP {resp.status_code}", request=resp.request, response=resp
                )
            resp.raise_for_status()
            return resp.json()

    async def discover(self, keyword: str) -> SourceResult:
        limiter = _get_limiter(self.cfg)
        data = await limiter.run(
            "crt.sh",
            lambda: with_retry(
                lambda: self._fetch(keyword),
                attempts=self.cfg.retry_attempts,
                retry_on=_HTTP_RETRY,
            ),
        )
        # The JSON API gives no truncation signal; we do not fake one.
        if not isinstance(data, list):
            raise ValueError(f"unexpected crt.sh JSON body: {type(data).__name__}")
        cands = _candidates(
            (i.get("name_value", "") for i in data if isinstance(i, dict)), self.name
        )
        return SourceResult(cands, SourceHit(self.name, len(cands)))


INDETERMINATE = "crtsh incompleto/indeterminado"


async def _http_safe(cfg: Config, keyword: str) -> SourceResult:
    """HTTP fetch that never raises: failures come back as an errored, truncated hit."""
    try:
        return await CrtShHttp(cfg).discover(keyword)
    except (httpx.HTTPError, ValueError) as e:  # HTTPStatusError, transport errors, bad JSON
        msg = f"{type(e).__name__}: {e}"
        return SourceResult([], SourceHit("crtsh_http", 0, truncated=True, error=msg))


async def crtsh_discover(keyword: str, cfg: Config) -> SourceResult:
    """Postgres first; HTTP fallback. Never raises.

    Only a Postgres query that COMPLETED (truncated=False) is trusted as complete.
    If PG timed out, the HTTP result is flagged truncated=True and an empty HTTP
    answer is reported as indeterminate rather than as a clean zero.
    """
    try:
        pg = await CrtShPostgres(cfg).discover(keyword)
    except (psycopg.Error, OSError):
        pg = None  # PG unreachable: HTTP is all we have, but PG never completed
        reason = "pg indisponivel"
    else:
        if not pg.hit.truncated:
            return pg
        reason = "pg timeout"
    http = await _http_safe(cfg, keyword)
    base = pg.candidates if pg else []
    if http.hit.error:  # HTTP failed too
        return SourceResult(
            base + http.candidates,
            SourceHit("crtsh_http", len(base), True, f"{reason}; {http.hit.error}"),
        )
    pg = pg or SourceResult([], SourceHit("crtsh_pg", 0))
    error = INDETERMINATE if not http.candidates else f"{reason}; resultado HTTP possivelmente incompleto"
    return SourceResult(
        pg.candidates + http.candidates,
        SourceHit("crtsh_http", len(pg.candidates) + len(http.candidates), True, error),
    )
