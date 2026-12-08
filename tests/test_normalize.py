import pytest

from domain_sweep.models import Candidate
from domain_sweep.normalize import dedupe_roots, to_registrable


@pytest.mark.parametrize("raw,expected", [
    ("*.mail.Exemplo.COM", "exemplo.com"),
    ("api.exemplo.com.", "exemplo.com"),
    ("sub.loja.exemplo.com.br", "exemplo.com.br"),
    ("xn--bcher-kva.de", "bücher.de"),
    ("not a host", None),
    ("localhost", None),
    ("a.exemplo.com\nb.other.com", None),
    ("a.exemplo.com\tb.other.com", None),
])
def test_to_registrable(raw, expected):
    assert to_registrable(raw) == expected


def test_dedupe_merges_sources():
    cands = [Candidate("a.exemplo.com", "crtsh_pg"), Candidate("exemplo.com", "dnstwist"),
             Candidate("b.exemplo.com", "crtsh_pg")]
    assert dedupe_roots(cands) == {"exemplo.com": ["crtsh_pg", "dnstwist"]}
