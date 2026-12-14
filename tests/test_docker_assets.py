from __future__ import annotations

import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_keeps_the_proxy_on_host_network() -> None:
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    services = compose["services"]
    for name in ("proxy", "setup"):
        service = services[name]
        assert service["network_mode"] == "host"
        assert "ports" not in service
        assert "${FROSTGATE_UID" in service["user"]
        assert any("${HOME}/.frostgate" in item for item in service["volumes"])
        assert any(item.endswith(":${FROSTGATE_PROJECT}") for item in service["volumes"])
        assert service["working_dir"].startswith("${FROSTGATE_PROJECT")
        assert "FROSTGATE_HOST_BINARIES" in service["environment"]
        assert "FROSTGATE_LITELLM_API_KEY" in service["environment"]
    proxy = services["proxy"]
    assert proxy["command"][:3] == ["start", "--host", "127.0.0.1"]
    assert services["setup"]["profiles"] == ["tools"]
    assert services["setup"]["entrypoint"] == ["frostgate-node"]


def test_image_installs_both_runtimes_and_protocol_extras() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in text
    assert "FROM node:22-bookworm-slim AS cli" in text
    assert 'pip install ".[protocols]"' in text
    assert "frostgate-node" in text


def test_wrapper_is_executable() -> None:
    wrapper = ROOT / "docker" / "frostgate"
    assert os.access(wrapper, os.X_OK)
    assert "FROSTGATE_HOST_BINARIES" in wrapper.read_text(encoding="utf-8")
