# RakshaSetu — National Infrastructure Cyber Defence System

India's infrastructure threat detection and response engine.
Protects: Power grids, Water plants, Hospitals, Railways, Telecom.

---

## Features
- Real-time risk scoring (0–100) for every login attempt in under 20ms
- Geo-blocking: drops connections from hostile nations in under 1ms
- Attack memory: blocked IPs auto-blocked across all sectors in 800ms
- Honeypot traps: silently profiles attackers on fake systems
- Officer mobile alerts with one-tap block

---

## Quick start (3 commands)

```bash
# 1. Install dependencies
pip install fastapi uvicorn pytest --break-system-packages

# 2. Run the Brain server
cd brain && python main.py
# Server starts at http://localhost:8000

# 3. Open the dashboard
open dashboard/index.html
```

---

## Run tests
```bash
python -m pytest tests/test_all.py -v
# 25 tests — all must pass before deployment
```

---

## Project structure
```
raksha-setu/
├── brain/
│   ├── main.py          # FastAPI server — receives events, returns decisions
│   ├── risk_engine.py   # Scores every event 0–100 in <20ms
│   ├── memory_db.py     # Stores attack patterns, sub-ms IP lookup
│   ├── geo_blocker.py   # Country-level IP blocking
│   └── alert_manager.py # Push notifications to officer phones
├── dashboard/
│   └── index.html       # Full web dashboard (no build step needed)
├── tests/
│   └── test_all.py      # 25 tests covering all components
└── README.md
```

---

## API endpoints

| Method | Endpoint              | Description                          |
|--------|-----------------------|--------------------------------------|
| POST   | /event                | Sensor agent reports a login attempt |
| POST   | /block                | Officer one-tap block                |
| POST   | /honeypot             | Honeypot system reports a hit        |
| GET    | /stats                | Dashboard metrics                    |
| GET    | /memory               | All known threat IPs                 |
| GET    | /geo/blocked          | Country block list                   |
| POST   | /geo/toggle/{code}    | Toggle country block                 |
| WS     | /ws/dashboard         | Real-time WebSocket feed             |

---

## Example API call (sensor agent reporting a login attempt)
```bash
curl -X POST http://localhost:8000/event \
  -H "Content-Type: application/json" \
  -d '{
    "ip": "185.220.101.47",
    "sector": "power",
    "device_id": "UNKNOWN-DEVICE",
    "country": "PK",
    "failed_attempts": 50,
    "timestamp": "2025-05-03T02:30:00"
  }'

# Response:
# {"action": "block", "risk_score": 100, "reason": "Blocked country: PK"}
```

---

## Production upgrades needed before real deployment
1. Replace in-memory sets with PostgreSQL + Redis
2. Replace demo GeoIP lookup with MaxMind GeoLite2 database
3. Replace print() alerts with Firebase Cloud Messaging (FCM)
4. Replace Kafka stub with real Apache Kafka cluster
5. Add TLS/HTTPS to all endpoints
6. Add authentication to API (JWT tokens for sector agents)
7. Get MeitY and NCIIPC written authorisation before connecting to real infrastructure
8. Run 6-month simulation in test lab before any production deployment

---

## Legal notice
This system is for authorised use only. Connecting to government infrastructure
without written authorisation from MeitY/NCIIPC is illegal under IT Act 2000.
Always operate within the law.
