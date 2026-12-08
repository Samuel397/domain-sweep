from domain_sweep.models import SourceHit, RegistrationInfo


def test_sourcehit_defaults():
    h = SourceHit(source="crtsh_pg", count=3)
    assert h.truncated is False and h.error is None


def test_registrationinfo_indeterminate_allowed():
    r = RegistrationInfo(registered=None, via="none")
    assert r.registered is None
