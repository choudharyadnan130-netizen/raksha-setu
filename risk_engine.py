"""
RakshaSetu — Risk Scoring Engine
Calculates 0-100 risk score for every login/event in under 20ms.
Each rule adds points. Score >= 81 = auto-block.
"""

import time
from dataclasses import dataclass, field
from typing import Optional
from collections import defaultdict, deque


@dataclass
class ScoredEvent:
    score: int
    reason: str
    triggered_rules: list[str]


class RiskEngine:

    def __init__(self):
        # Track recent attempts per IP (sliding window)
        # ip -> deque of timestamps
        self._attempt_windows: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        # Registered device IDs (in production: load from DB)
        self._known_devices: set[str] = {
            "dev-gov-001", "dev-gov-002", "dev-power-admin",
            "dev-water-001", "dev-hospital-main"
        }
        # Known internal subnets (in production: load from config)
        self._internal_subnets = ["10.", "192.168.", "172.16.", "172.17."]

    # ── Main scoring method ─────────────────────────────────────────────────────

    def score(self, event) -> dict:
        start     = time.time()
        score     = 0
        reasons   = []
        triggered = []

        ip         = event.ip or ""
        country    = (event.country or "").upper()
        device_id  = event.device_id or ""
        sector     = event.sector or ""
        failed     = event.failed_attempts or 0
        data_bytes = event.data_bytes or 0

        # Track this attempt
        self._attempt_windows[ip].append(time.time())

        # ── Rule 1: Geo-check (fastest, exits early) ─────────────────────────
        BLOCKED_COUNTRIES = {"PK", "CN", "KP", "IR", "RU"}
        if country in BLOCKED_COUNTRIES:
            return {"score": 100,
                    "reason": f"Blocked country: {country}",
                    "triggered_rules": ["GEO_BLOCK"],
                    "latency_ms": self._ms(start)}

        # ── Rule 2: Brute force detection ─────────────────────────────────────
        recent_5min  = self._count_recent(ip, seconds=300)
        recent_1min  = self._count_recent(ip, seconds=60)

        if recent_1min > 100:
            score += 45
            triggered.append("BRUTE_FORCE_EXTREME")
            reasons.append(f"{recent_1min} attempts in last 60s")
        elif recent_1min > 20:
            score += 30
            triggered.append("BRUTE_FORCE_HIGH")
            reasons.append(f"{recent_1min} attempts in last 60s")
        elif recent_5min > 50:
            score += 20
            triggered.append("BRUTE_FORCE_MEDIUM")
            reasons.append(f"{recent_5min} attempts in 5 min")

        if failed > 10:
            score += 20
            triggered.append("MANY_FAILED_LOGINS")
            reasons.append(f"{failed} consecutive failures")
        elif failed > 3:
            score += 10
            triggered.append("FAILED_LOGINS")

        # ── Rule 3: Time-based anomaly ────────────────────────────────────────
        try:
            from datetime import datetime
            ts   = datetime.fromisoformat(event.timestamp) if event.timestamp else datetime.now()
            hour = ts.hour
            if 0 <= hour <= 5:
                score += 25
                triggered.append("DEEP_NIGHT_LOGIN")
                reasons.append(f"Login at {hour:02d}:00 — deep night access")
            elif hour >= 23 or hour <= 5:
                score += 15
                triggered.append("OFF_HOURS_LOGIN")
                reasons.append("Off-hours login attempt")
        except Exception:
            pass

        # ── Rule 4: Unknown device ─────────────────────────────────────────────
        if device_id and device_id not in self._known_devices:
            score += 30
            triggered.append("UNKNOWN_DEVICE")
            reasons.append(f"Unregistered device: {device_id}")
        elif not device_id:
            score += 10
            triggered.append("NO_DEVICE_ID")

        # ── Rule 5: Foreign IP (not blocked country, but not Indian) ──────────
        if country and country != "IN" and country not in BLOCKED_COUNTRIES:
            score += 20
            triggered.append("FOREIGN_IP")
            reasons.append(f"Non-Indian IP: {country}")

        # ── Rule 6: Internal IP with suspicious behaviour ─────────────────────
        is_internal = any(ip.startswith(s) for s in self._internal_subnets)
        if is_internal and failed > 5:
            score += 15
            triggered.append("INTERNAL_SUSPICIOUS")
            reasons.append("Internal IP with multiple failures — possible insider threat")

        # ── Rule 7: Sector-specific rules ────────────────────────────────────
        HIGH_RISK_SECTORS = {"nuclear", "power", "water"}
        if sector.lower() in HIGH_RISK_SECTORS:
            score = int(score * 1.2)   # 20% multiplier on critical sectors
            triggered.append("CRITICAL_SECTOR_MULTIPLIER")

        # ── Rule 8: Suspicious commands ───────────────────────────────────────
        DANGEROUS_CMDS = ["shutdown", "override", "emergency_stop",
                          "valve_open", "disable_alarm", "root", "sudo"]
        cmd = (event.command or "").lower()
        if any(dc in cmd for dc in DANGEROUS_CMDS):
            score += 35
            triggered.append("DANGEROUS_COMMAND")
            reasons.append(f"Dangerous command detected: {event.command}")

        # ── Rule 9: Mass data exfiltration ────────────────────────────────────
        MB = 1024 * 1024
        if data_bytes > 100 * MB:
            score += 40
            triggered.append("MASS_DATA_EXPORT")
            reasons.append(f"Large data transfer: {data_bytes // MB}MB")
        elif data_bytes > 10 * MB:
            score += 20
            triggered.append("LARGE_DATA_EXPORT")

        # ── Cap at 100 ────────────────────────────────────────────────────────
        score = min(score, 100)

        reason_str = "; ".join(reasons) if reasons else "Normal activity"
        return {
            "score":           score,
            "reason":          reason_str,
            "triggered_rules": triggered,
            "latency_ms":      self._ms(start)
        }

    # ── Helpers ─────────────────────────────────────────────────────────────────

    def _count_recent(self, ip: str, seconds: int) -> int:
        now    = time.time()
        cutoff = now - seconds
        window = self._attempt_windows[ip]
        return sum(1 for t in window if t >= cutoff)

    def _ms(self, start: float) -> float:
        return round((time.time() - start) * 1000, 2)

    def get_decision(self, score: int) -> str:
        if score >= 81: return "BLOCK"
        if score >= 61: return "CHALLENGE"
        if score >= 31: return "FLAG"
        return "ALLOW"
