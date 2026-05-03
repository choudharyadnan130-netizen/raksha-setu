"""
RakshaSetu — Brain Server
Central risk scoring and threat response engine
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import asyncio, json, time, random
from datetime import datetime
from risk_engine import RiskEngine
from memory_db import AttackMemory
from geo_blocker import GeoBlocker
from alert_manager import AlertManager

app = FastAPI(title="RakshaSetu Brain Server", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                  allow_methods=["*"], allow_headers=["*"])

# Core components
risk_engine  = RiskEngine()
memory       = AttackMemory()
geo          = GeoBlocker()
alert_mgr    = AlertManager()

# Connected dashboard websockets
dashboard_clients: list[WebSocket] = []

# ── Models ─────────────────────────────────────────────────────────────────────

class LoginEvent(BaseModel):
    ip: str
    sector: str                     # power / water / hospital / rail / telecom
    user_id: Optional[str] = None
    device_id: Optional[str] = None
    command: Optional[str] = None
    country: Optional[str] = None
    timestamp: Optional[str] = None
    failed_attempts: int = 0
    data_bytes: int = 0

class BlockCommand(BaseModel):
    ip: str
    officer_id: str
    reason: Optional[str] = None
    sectors: str = "ALL"

# ── Routes ──────────────────────────────────────────────────────────────────────

@app.post("/event")
async def receive_event(event: LoginEvent):
    """
    Called by every sensor agent.
    Scores the event and takes automated action.
    """
    start = time.time()

    # Enrich with geo data if not provided
    if not event.country:
        event.country = geo.lookup_country(event.ip)

    # Calculate risk score
    result = risk_engine.score(event)
    score  = result["score"]
    reason = result["reason"]

    # Automated responses
    action = "allow"
    if score >= 81:
        memory.store(event, score)
        alert_mgr.notify_officer(event, score, reason)
        action = "block"
    elif score >= 61:
        action = "challenge"    # Require 2nd factor
    elif score >= 31:
        action = "flag"         # Watch closely

    # Build response log entry
    log_entry = {
        "id":         f"evt-{int(time.time()*1000)}",
        "ip":         event.ip,
        "country":    event.country,
        "sector":     event.sector,
        "risk_score": score,
        "reason":     reason,
        "action":     action,
        "timestamp":  datetime.now().isoformat(),
        "latency_ms": round((time.time() - start) * 1000, 1)
    }

    # Push to all connected dashboards in real time
    await broadcast(log_entry)

    return {"action": action, "risk_score": score, "reason": reason}


@app.post("/block")
async def manual_block(cmd: BlockCommand):
    """Officer one-tap block from mobile app"""
    memory.force_block(cmd.ip, f"Officer {cmd.officer_id}: {cmd.reason}")
    # In production: broadcast via Kafka to all sector agents
    await broadcast({
        "type":       "manual_block",
        "ip":         cmd.ip,
        "officer_id": cmd.officer_id,
        "timestamp":  datetime.now().isoformat()
    })
    return {"status": "blocked", "ip": cmd.ip, "propagated_to": "ALL_SECTORS"}


@app.post("/honeypot")
async def honeypot_hit(event: LoginEvent):
    """Called when an attacker enters a honeypot"""
    event.ip = event.ip or "unknown"
    memory.store(event, 95)
    alert_mgr.notify_officer(event, 95, "Honeypot triggered — attacker profiled")
    log = {
        "type":      "honeypot",
        "ip":        event.ip,
        "sector":    event.sector,
        "risk_score": 95,
        "timestamp": datetime.now().isoformat()
    }
    await broadcast(log)
    return {"status": "attacker_profiled", "ip": event.ip}


@app.get("/stats")
def get_stats():
    """Dashboard metrics"""
    return memory.get_stats()


@app.get("/memory")
def get_memory():
    """Return all known threat IPs"""
    return memory.get_all()


@app.get("/geo/blocked")
def get_blocked_countries():
    return geo.get_blocked_list()


@app.post("/geo/toggle/{country_code}")
def toggle_country(country_code: str, block: bool = True):
    geo.toggle(country_code, block)
    return {"country": country_code, "blocked": block}


@app.websocket("/ws/dashboard")
async def dashboard_ws(ws: WebSocket):
    """Real-time feed to dashboard"""
    await ws.accept()
    dashboard_clients.append(ws)
    try:
        while True:
            await ws.receive_text()   # keep-alive
    except WebSocketDisconnect:
        dashboard_clients.remove(ws)


async def broadcast(data: dict):
    """Push event to all connected dashboards"""
    msg = json.dumps(data)
    dead = []
    for ws in dashboard_clients:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        dashboard_clients.remove(ws)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
