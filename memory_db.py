"""
RakshaSetu — Attack Memory Database
Stores every attack permanently. Checks known IPs in under 1ms using in-memory set.
In production: backed by PostgreSQL + Redis.
"""

import time
from datetime import datetime
from collections import defaultdict
from typing import Optional


class AttackMemory:

    def __init__(self):
        # Fast in-memory sets (in production: backed by Redis)
        self._blocked_ips:  set[str] = set()
        self._known_ips:    dict[str, dict] = {}

        # Full attack log
        self._events: list[dict] = []

        # Stats counters
        self._stats = {
            "total_attempts": 0,
            "total_blocked":  0,
            "honeypot_hits":  0,
            "sectors":        defaultdict(int),
            "countries":      defaultdict(int),
        }

        # Seed with known bad actors
        self._seed_known_threats()

    # ── Core operations ─────────────────────────────────────────────────────────

    def is_known(self, ip: str) -> bool:
        """Sub-millisecond check — O(1) set lookup"""
        return ip in self._blocked_ips

    def store(self, event, score: int):
        """Record attack and add IP to block list"""
        ip = event.ip

        self._stats["total_attempts"] += 1
        self._stats["total_blocked"]  += 1
        self._stats["sectors"][event.sector] += 1
        if event.country:
            self._stats["countries"][event.country] += 1

        if ip in self._known_ips:
            self._known_ips[ip]["hit_count"] += 1
            self._known_ips[ip]["last_seen"]  = datetime.now().isoformat()
        else:
            self._known_ips[ip] = {
                "ip":        ip,
                "country":   event.country or "Unknown",
                "sector":    event.sector,
                "technique": self._infer_technique(event, score),
                "score":     score,
                "hit_count": 1,
                "first_seen": datetime.now().isoformat(),
                "last_seen":  datetime.now().isoformat(),
            }

        self._blocked_ips.add(ip)

        # Append to full event log (keep last 500)
        self._events.append({
            "id":        f"evt-{int(time.time()*1000)}",
            "ip":        ip,
            "country":   event.country or "?",
            "sector":    event.sector,
            "score":     score,
            "technique": self._infer_technique(event, score),
            "timestamp": datetime.now().isoformat(),
            "action":    "blocked"
        })
        if len(self._events) > 500:
            self._events = self._events[-500:]

    def force_block(self, ip: str, reason: str = "Manual"):
        """Officer one-tap block"""
        self._blocked_ips.add(ip)
        self._known_ips[ip] = {
            "ip":        ip,
            "country":   "?",
            "sector":    "Manual",
            "technique": reason,
            "score":     100,
            "hit_count": 1,
            "first_seen": datetime.now().isoformat(),
            "last_seen":  datetime.now().isoformat(),
        }
        self._stats["total_blocked"] += 1

    def record_attempt(self):
        self._stats["total_attempts"] += 1

    def record_honeypot(self):
        self._stats["honeypot_hits"] += 1

    # ── Queries ─────────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        return {
            "total_attempts": self._stats["total_attempts"],
            "total_blocked":  self._stats["total_blocked"],
            "honeypot_hits":  self._stats["honeypot_hits"],
            "ips_in_memory":  len(self._blocked_ips),
            "top_sectors":    dict(sorted(
                self._stats["sectors"].items(),
                key=lambda x: x[1], reverse=True)[:5]),
            "top_countries":  dict(sorted(
                self._stats["countries"].items(),
                key=lambda x: x[1], reverse=True)[:5]),
        }

    def get_all(self) -> list:
        return list(self._known_ips.values())

    def get_recent_events(self, limit: int = 50) -> list:
        return list(reversed(self._events[-limit:]))

    # ── Internals ───────────────────────────────────────────────────────────────

    def _infer_technique(self, event, score: int) -> str:
        if (event.failed_attempts or 0) > 10:
            return "Brute force"
        if (event.data_bytes or 0) > 10 * 1024 * 1024:
            return "Data exfiltration"
        cmd = (event.command or "").lower()
        if any(c in cmd for c in ["shutdown", "override", "disable"]):
            return "Command injection"
        if event.device_id and event.device_id not in ["dev-gov-001"]:
            return "Unauthorized device"
        if score >= 90:
            return "APT / Nation-state"
        return "Credential attack"

    def _seed_known_threats(self):
        """Pre-load known bad IPs (in production: load from threat intel feeds)"""
        known_bad = [
            ("185.220.101.47", "PK", "power",    "Brute force"),
            ("91.108.56.130",  "RU", "hospital", "Data exfiltration"),
            ("61.135.169.125", "CN", "water",    "SCADA injection"),
            ("5.188.86.172",   "KP", "rail",     "APT"),
        ]
        for ip, country, sector, technique in known_bad:
            self._blocked_ips.add(ip)
            self._known_ips[ip] = {
                "ip": ip, "country": country, "sector": sector,
                "technique": technique, "score": 99, "hit_count": 0,
                "first_seen": "2024-01-01T00:00:00",
                "last_seen":  "2024-01-01T00:00:00",
            }
