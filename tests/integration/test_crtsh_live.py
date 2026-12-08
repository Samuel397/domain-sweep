import httpx
import psycopg
import pytest

from domain_sweep.config import load_config
from domain_sweep.sources.crtsh import crtsh_discover


@pytest.mark.integration
async def test_crtsh_pg_completes_for_real_keyword():
    try:
        res = await crtsh_discover("cvmm", load_config(None))
    except (psycopg.Error, httpx.HTTPError, OSError) as e:
        pytest.skip(f"network blocked / crt.sh unavailable: {e!r}")
    print(f"\nLIVE cvmm: source={res.hit.source} count={len(res.candidates)} "
          f"truncated={res.hit.truncated} error={res.hit.error}")
    assert isinstance(res.candidates, list)
    assert isinstance(res.hit.truncated, bool)
