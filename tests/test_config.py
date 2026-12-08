from domain_sweep.config import load_config


def test_defaults_are_conservative():
    c = load_config(None)
    assert c.per_host_rate <= 5 and c.retry_attempts >= 1 and c.permutation_cap > 0


def test_yaml_then_env_override(tmp_path, monkeypatch):
    p = tmp_path / "c.yaml"
    p.write_text("per_host_rate: 1.0\n")
    monkeypatch.setenv("DOMAIN_SWEEP_PER_HOST_RATE", "0.5")
    c = load_config(p)
    assert c.per_host_rate == 0.5
