import asyncio
from ipaddress import IPv4Address
import json

import httpx
import pytest

from app.onedash import OneDashClient


def mock_api(monkeypatch, handler):
    async_client = httpx.AsyncClient
    monkeypatch.setattr(
        "app.onedash.httpx.AsyncClient",
        lambda **kwargs: async_client(transport=httpx.MockTransport(handler), **kwargs),
    )


def test_paid_order_with_pending_provisioning_is_not_repeated(monkeypatch):
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.path == "/api/vps/create"
        assert request.headers["Authorization"] == "Bearer test-key"
        body = json.loads(request.content)
        assert body["location"] == "msk"
        assert body["system"] == "ubuntu_24"
        assert body["additional_options"] == {"static_ip": True}
        return httpx.Response(202, json={"type": True, "order_id": 82, "processing": True})

    mock_api(monkeypatch, handler)
    assert asyncio.run(OneDashClient("test-key").create_moscow_vps(5, 7, "intel")) == 82
    assert len(requests) == 1


def test_replace_ip_preserves_payment_state_without_authorizing_recreation(monkeypatch):
    def handler(request):
        assert request.url.path == "/api/vps/82/ip"
        assert request.headers["Idempotency-Key"] == "test-operation-82"
        assert json.loads(request.content) == {"new_ip": "203.0.113.21", "confirm": True}
        return httpx.Response(200, json={"type": True, "data": {"status": "payment_required"}})

    mock_api(monkeypatch, handler)
    result = asyncio.run(OneDashClient("test-key").replace_dedicated_ip(
        82, IPv4Address("203.0.113.21"), idempotency_key="test-operation-82",
    ))
    assert result["status"] == "payment_required"


def test_rejected_response_does_not_expose_provider_body(monkeypatch):
    mock_api(monkeypatch, lambda request: httpx.Response(
        200, json={"type": False, "message": "secret provider payload"},
    ))
    with pytest.raises(RuntimeError, match=r"^OneDash POST vps/82/credentials failed \(HTTP 200\)$"):
        asyncio.run(OneDashClient("test-key").credentials(82))
