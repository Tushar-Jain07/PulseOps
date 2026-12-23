"""Interactive outage injection and traffic simulator controls for live demos."""

from fastapi import APIRouter, Depends, Request

from app.schemas import BurstRequest, OutageRequest
from app.security import Principal, require_access

router = APIRouter(prefix="/api/v1/simulator", tags=["simulator"])


@router.get("/status")
def simulator_status(
    request: Request,
    _principal: Principal = Depends(require_access("viewer")),
) -> dict:
    sim = request.app.state.simulator
    return {
        "running": sim.is_running,
        "active_outages": sim.active_outages(),
    }


@router.post("/outage")
def trigger_outage(
    payload: OutageRequest,
    request: Request,
    _principal: Principal = Depends(require_access("admin")),
) -> dict:
    sim = request.app.state.simulator
    info = sim.trigger_outage(
        outage_type=payload.outage_type,
        service=payload.service,
        duration_seconds=payload.duration_seconds,
    )
    return {"status": "triggered", **info}


@router.post("/burst")
async def trigger_burst(
    payload: BurstRequest,
    request: Request,
    _principal: Principal = Depends(require_access("admin")),
) -> dict:
    sim = request.app.state.simulator
    depth = await sim.inject_burst(
        count=payload.count,
        outage_type=payload.outage_type,
        service=payload.service,
    )
    return {
        "status": "enqueued",
        "count": payload.count,
        "outage_type": payload.outage_type,
        "queue_depth": depth,
    }


@router.post("/clear")
def clear_outages(
    request: Request,
    _principal: Principal = Depends(require_access("admin")),
) -> dict:
    sim = request.app.state.simulator
    cleared = sim.clear_outages()
    return {"status": "cleared", "cleared_count": cleared}
