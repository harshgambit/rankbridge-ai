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
