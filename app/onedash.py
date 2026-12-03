"""Client for the OneDash API 2.0 used to provision a Russian VPN node."""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any

import httpx


class OneDashRequestError(RuntimeError):
    def __init__(self, http_status: int, code: str, method: str, path: str) -> None:
        self.http_status = http_status
        messages = {
            "ip_not_allowed": "Разрешите внешний IP панели в списке доступа API OneDash",
            "credentials_whitelist_required": "Укажите внешний IP панели в списке доступа API OneDash",
            "ip_whitelist_required": "Укажите внешний IP панели в списке доступа API OneDash",
            "data_loss_confirmation_required": "OneDash требует пересоздать VPS для этого адреса",
        }
        super().__init__(messages.get(code, f"OneDash {method} {path} failed (HTTP {http_status})"))


class OneDashClient:
    def __init__(self, token: str, *, timeout: float = 30) -> None:
        self.token = token.strip()
        self.timeout = timeout

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not self.token:
            raise RuntimeError("OneDash API key is missing")
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                response = await client.request(
                    method, f"https://api.rdp-onedash.ru/api/{path}",
                    params=params, json=body, headers=headers,
                )
        except httpx.RequestError:
            raise RuntimeError("OneDash API недоступен. Проверьте операцию в кабинете OneDash.") from None
        try:
            payload = response.json()
        except ValueError:
            payload = None
        # Responses can contain SSH credentials or payment URLs.
        if not response.is_success or not isinstance(payload, dict) or payload.get("type") is not True:
            code = payload.get("err") if isinstance(payload, dict) else None
            raise OneDashRequestError(response.status_code, code if isinstance(code, str) else "", method, path)
        return payload

    async def moscow_tariffs(self, processor: str) -> list[dict[str, Any]]:
        result = await self._request("GET", "tariffs", params={"location": "msk", "processor": processor})
        items = self._object(result).get("items")
        if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
            raise RuntimeError("OneDash returned an invalid tariff list")
        return items

    async def create_moscow_vps(self, tariff_id: int, period: int, processor: str) -> int:
        # A timeout can leave a paid order. The caller must reconcile it before any retry.
        result = await self._request("POST", "vps/create", body={
            "location": "msk",
            "processor": processor,
            "system": "ubuntu_24",
            "tariff_id": tariff_id,
            "period": period,
            "count": 1,
            "additional_options": {"static_ip": True},
            "confirm": True,
        })
        order_id = result.get("order_id")
        if type(order_id) is not int or order_id < 1:
            raise RuntimeError("OneDash did not return an order ID. Check orders before retrying.")
        return order_id

    async def order(self, order_id: int) -> dict[str, Any]:
        return self._object(await self._request("POST", "orders/info", body={"order_id": order_id}))

    async def credentials(self, vps_id: int) -> dict[str, Any]:
        return self._object(await self._request("POST", f"vps/{vps_id}/credentials", body={}))

    async def servers(self) -> list[dict[str, Any]]:
        items = self._object(await self._request("GET", "vps")).get("items")
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise RuntimeError("OneDash returned an invalid VPS list")
        return items

    async def delete_info(self, vps_id: int) -> dict[str, Any]:
        return self._object(await self._request("GET", f"vps/{vps_id}/delete-info"))

    async def delete(self, vps_id: int) -> None:
        await self._request("POST", f"vps/{vps_id}/delete", body={"confirm": True})

    async def replacement_ips(self, vps_id: int) -> dict[str, Any]:
        return self._object(await self._request("GET", f"vps/{vps_id}/ips"))

    async def replace_dedicated_ip(
        self, vps_id: int, address: IPv4Address, *, idempotency_key: str,
    ) -> dict[str, Any]:
        if not idempotency_key:
            raise ValueError("An idempotency key is required for OneDash IP changes")
        # The provider requires allow_data_loss for recreation. Omit it so that
        # a change rejected in place cannot recreate the VPS.
        result = await self._request(
            "POST", f"vps/{vps_id}/ip",
            body={"new_ip": str(address), "confirm": True}, idempotency_key=idempotency_key,
        )
        operation = result.get("data", result)
        if not isinstance(operation, dict) or operation.get("status") not in {
            "payment_required", "accepted", "completed",
        }:
            raise RuntimeError("OneDash returned an unknown IP change status")
        return operation

    @staticmethod
    def _object(result: dict[str, Any]) -> dict[str, Any]:
        data = result.get("data")
        if not isinstance(data, dict):
            raise RuntimeError("OneDash returned an invalid response")
        return data
