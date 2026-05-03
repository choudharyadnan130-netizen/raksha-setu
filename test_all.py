"""
RakshaSetu — Test Suite
Run: python -m pytest tests/test_all.py -v
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'brain'))

import pytest
from types import SimpleNamespace
from risk_engine import RiskEngine
from memory_db   import AttackMemory
from geo_blocker import GeoBlocker


def make_event(**kwargs):
    defaults = dict(
        ip="10.0.0.1", sector="power", user_id="user1",
        device_id="dev-gov-001", command="", country="IN",
        timestamp="2024-06-15T10:00:00", failed_attempts=0, data_bytes=0
    )
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


# ── Risk Engine Tests ──────────────────────────────────────────────────────────

class TestRiskEngine:
    engine = RiskEngine()

    def test_normal_login_is_low_risk(self):
        e = make_event()
        r = self.engine.score(e)
        assert r["score"] < 30, f"Normal login should score <30, got {r['score']}"

    def test_blocked_country_scores_100(self):
        for country in ["PK", "CN", "KP", "IR"]:
            e = make_event(ip="185.220.1.1", country=country)
            r = self.engine.score(e)
            assert r["score"] == 100, f"{country} should score 100"

    def test_brute_force_high_score(self):
        e = make_event(ip="9.9.9.9", country="IN", failed_attempts=50)
        # Simulate many rapid attempts
        for _ in range(110):
            self.engine.score(make_event(ip="9.9.9.9", country="IN"))
        r = self.engine.score(e)
        assert r["score"] >= 50, f"Brute force should score >=50, got {r['score']}"

    def test_off_hours_login_raises_score(self):
        e_day   = make_event(timestamp="2024-06-15T10:00:00")
        e_night = make_event(timestamp="2024-06-15T02:00:00")
        r_day   = self.engine.score(e_day)
        r_night = self.engine.score(e_night)
        assert r_night["score"] > r_day["score"], "Night login must score higher than day"

    def test_unknown_device_raises_score(self):
        e_known   = make_event(device_id="dev-gov-001")
        e_unknown = make_event(device_id="UNKNOWN-DEVICE-XYZ")
        r_known   = self.engine.score(e_known)
        r_unknown = self.engine.score(e_unknown)
        assert r_unknown["score"] > r_known["score"]

    def test_dangerous_command_raises_score(self):
        e = make_event(command="shutdown all")
        r = self.engine.score(e)
        assert r["score"] >= 35, f"Dangerous command should score >=35, got {r['score']}"

    def test_mass_data_export_raises_score(self):
        e = make_event(data_bytes=200 * 1024 * 1024)   # 200MB
        r = self.engine.score(e)
        assert r["score"] >= 40

    def test_critical_sector_multiplier(self):
        e_power  = make_event(sector="power",   failed_attempts=5)
        e_telecom= make_event(sector="telecom", failed_attempts=5)
        r_power  = self.engine.score(e_power)
        r_telecom= self.engine.score(e_telecom)
        assert r_power["score"] >= r_telecom["score"]

    def test_score_never_exceeds_100(self):
        e = make_event(
            ip="185.220.1.1", country="PK", failed_attempts=999,
            data_bytes=999*1024*1024, command="shutdown override",
            device_id="UNKNOWN", timestamp="2024-06-15T02:00:00"
        )
        r = self.engine.score(e)
        assert r["score"] <= 100

    def test_score_never_below_zero(self):
        e = make_event()
        r = self.engine.score(e)
        assert r["score"] >= 0

    def test_decision_thresholds(self):
        assert self.engine.get_decision(90) == "BLOCK"
        assert self.engine.get_decision(70) == "CHALLENGE"
        assert self.engine.get_decision(40) == "FLAG"
        assert self.engine.get_decision(10) == "ALLOW"

    def test_latency_under_20ms(self):
        e = make_event()
        r = self.engine.score(e)
        assert r["latency_ms"] < 20, f"Scoring must be <20ms, got {r['latency_ms']}ms"


# ── Geo Blocker Tests ─────────────────────────────────────────────────────────

class TestGeoBlocker:
    geo = GeoBlocker()

    def test_pakistan_ip_blocked_by_default(self):
        assert self.geo.is_blocked("185.220.1.1") is True

    def test_indian_internal_ip_not_blocked(self):
        assert self.geo.is_blocked("10.0.0.1") is False

    def test_toggle_blocks_country(self):
        self.geo.toggle("RU", True)
        assert self.geo.is_blocked("91.108.1.1") is True

    def test_toggle_unblocks_country(self):
        self.geo.toggle("PK", False)
        assert self.geo.is_blocked("185.220.1.1") is False
        self.geo.toggle("PK", True)   # restore

    def test_lookup_returns_country_code(self):
        assert self.geo.lookup_country("10.0.0.1") == "IN"
        assert self.geo.lookup_country("185.220.1.1") == "PK"
        assert self.geo.lookup_country("61.135.1.1") == "CN"


# ── Attack Memory Tests ───────────────────────────────────────────────────────

class TestAttackMemory:
    memory = AttackMemory()

    def test_new_ip_not_known(self):
        assert self.memory.is_known("8.8.8.8") is False

    def test_stored_ip_is_known(self):
        e = make_event(ip="1.2.3.4")
        self.memory.store(e, 85)
        assert self.memory.is_known("1.2.3.4") is True

    def test_force_block_works(self):
        self.memory.force_block("5.5.5.5", "Test block")
        assert self.memory.is_known("5.5.5.5") is True

    def test_seeded_bad_ips_are_known(self):
        assert self.memory.is_known("185.220.101.47") is True
        assert self.memory.is_known("61.135.169.125") is True

    def test_stats_update_on_store(self):
        before = self.memory.get_stats()["total_blocked"]
        e = make_event(ip="99.99.99.99", sector="water")
        self.memory.store(e, 90)
        after = self.memory.get_stats()["total_blocked"]
        assert after == before + 1

    def test_get_all_returns_list(self):
        result = self.memory.get_all()
        assert isinstance(result, list)
        assert len(result) >= 4   # At least the seeded threats


# ── Integration: Full event flow ──────────────────────────────────────────────

class TestIntegration:
    engine = RiskEngine()
    memory = AttackMemory()
    geo    = GeoBlocker()

    def test_end_to_end_block_flow(self):
        """Full pipeline: Pakistani IP → scored → blocked → stored → recalled"""
        e = make_event(ip="185.220.200.1", country="PK",
                       sector="power", failed_attempts=20)

        # Step 1: Score it
        result = self.engine.score(e)
        assert result["score"] == 100

        # Step 2: Store to memory
        self.memory.store(e, result["score"])

        # Step 3: Recall — must be known
        assert self.memory.is_known("185.220.200.1") is True

    def test_known_ip_recall_is_fast(self):
        """Memory lookup must be sub-millisecond"""
        import time
        e = make_event(ip="55.55.55.55")
        self.memory.store(e, 90)

        start = time.time()
        for _ in range(10_000):
            self.memory.is_known("55.55.55.55")
        elapsed_ms = (time.time() - start) * 1000

        avg_ms = elapsed_ms / 10_000
        assert avg_ms < 0.1, f"Memory lookup avg {avg_ms:.3f}ms — must be <0.1ms"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
