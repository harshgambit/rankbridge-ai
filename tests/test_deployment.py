def test_api_server_host_and_port_are_environment_configurable(monkeypatch):
    import uvicorn
    from rankbridge import api

    captured = {}
    monkeypatch.setenv("RANKBRIDGE_HOST", "0.0.0.0")
    monkeypatch.setenv("RANKBRIDGE_PORT", "8123")
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: captured.update(app=app, **kwargs))

    api.run()

    assert captured == {
        "app": "rankbridge.api:app",
        "host": "0.0.0.0",
        "port": 8123,
    }


def test_compose_trusts_forwarded_headers_only_from_fixed_api_gateway():
    from pathlib import Path

    compose = (Path(__file__).resolve().parents[1] / "compose.yaml").read_text(
        encoding="utf-8"
    )

    assert "FORWARDED_ALLOW_IPS: 172.31.250.4" in compose
    assert "ipv4_address: 172.31.250.4" in compose
    assert "ip_range: 172.31.250.128/25" in compose
    assert "FORWARDED_ALLOW_IPS: '*'" not in compose
