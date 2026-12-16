"""Same-origin network metadata, scoped offline key admission and detector settings."""
from ipaddress import ip_address, ip_network
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import Field, SecretStr, StrictBool, StrictInt, model_validator

from .schemas import Body
from ..core.network import THRESHOLDS
from ..core.network_ai import get_network_model
from ..services.errors import ServiceError

router = APIRouter()
Addresses = Annotated[list[str], Field(max_length=12)]


class NetworkConfig(Body):
    local_networks: Addresses = Field(default_factory=list)
    trusted_dns: Addresses = Field(default_factory=list)
    gateways: Addresses = Field(default_factory=list)
    thresholds: dict[str, Annotated[StrictInt, Field(ge=1, le=10**9)]] = Field(default_factory=dict)
    max_flows: StrictInt = Field(default=8192, ge=1, le=50000)
    window: float = Field(default=10, ge=1, le=300)
    cooldown: float = Field(default=30, ge=1, le=3600)
    flow_timeout: float = Field(default=120, ge=1, le=3600)
    dns_timeout: float = Field(default=15, ge=1, le=300)

    @model_validator(mode="after")
    def normalize(self):
        if self.thresholds.keys() - THRESHOLDS.keys():
            raise ValueError("Tên ngưỡng không hợp lệ.")
        self.thresholds = {**THRESHOLDS, **self.thresholds}
        self.local_networks = [str(ip_network(net, strict=False)) for net in self.local_networks]
        for items in (self.trusted_dns, self.gateways):
            if any("%" in value for value in items):
                raise ValueError("Địa chỉ IP cần tách khỏi tên interface.")
            items[:] = [str(ip_address(ip)) for ip in items]
        return self


class Rename(Body):
    name: str = Field(min_length=1, max_length=100)


class Authorization(Body):
    authorized: StrictBool
    bssid: str
    device: str
    key_type: Literal["tk"]
    key: SecretStr


@router.post("/api/network/keys")
async def authorize(request: Request, body: Authorization):
    rt = request.app.state.runtime
    return rt.keys.issue(authorized=body.authorized, bssid=body.bssid, device=body.device,
                         key_type=body.key_type, key=body.key.get_secret_value())


@router.get("/api/network/model")
async def model(request: Request):
    return await request.app.state.runtime.work(lambda: get_network_model().status())


@router.get("/api/network/config")
async def config(request: Request):
    rt = request.app.state.runtime
    return NetworkConfig.model_validate(await rt.work(rt.db.read, "network_config")).model_dump()


@router.put("/api/network/config")
async def save(request: Request, body: NetworkConfig):
    rt = request.app.state.runtime
    return await rt.work(rt.jobs.update_network_settings, body.model_dump())


@router.patch("/api/analysis/jobs/{key}")
async def rename(request: Request, key: UUID, body: Rename):
    if not body.name.isprintable():
        raise ServiceError("name", "Tên phiên có ký tự điều khiển.", 422)
    rt = request.app.state.runtime
    result = await rt.work(rt.db.write, "rename", {"id":key.hex, "name":body.name})
    rt.events.offer("history.changed", {"operation":"renamed", "job_id":key.hex})
    return result


@router.get("/api/jobs/{key}/network")
@router.get("/api/analysis/jobs/{key}/network")
async def snapshot(request: Request, key: UUID):
    rt = request.app.state.runtime
    job = rt.jobs.overlay(await rt.work(rt.db.read, "job", {"id":key.hex}))
    summary = job["summary"]
    net = summary.get("network", {}) if job["status"] in ("running", "complete") else {}
    return dict(mode=summary.get("analysis_mode", "insufficient"), summary=net,
                retained=net.get("retained", {}), job_id=key.hex, status=job["status"],
                results_provisional=job["status"] != "complete", error=job["error"])


@router.get("/api/jobs/{key}/network/{table}")
@router.get("/api/analysis/jobs/{key}/network/{table}")
async def records(request: Request, key: UUID, table: str,
                  limit: Annotated[int, Query(ge=1,le=200)] = 50,
                  offset: Annotated[int, Query(ge=0,le=1000000)] = 0,
                  q: Annotated[str, Query(max_length=128)] = "", sort: str = "", desc: bool = False,
                  ip: str = "", flow_id: str = "", category: str = "", source: str = "",
                  severity: str = "", since: float | None = None, until: float | None = None,
                  response: bool | None = None, protocol: str = ""):
    opts = {k:v for k,v in locals().items() if k not in ("request", "key")}
    rt = request.app.state.runtime
    return await rt.work(rt.db.read, "network_page", dict(opts, job_id=key.hex))
