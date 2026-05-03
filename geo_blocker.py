"""
RakshaSetu — Geo Blocker
Country-level IP blocking. In production uses MaxMind GeoIP2 database.
"""


class GeoBlocker:

    BLOCKED_BY_DEFAULT = {
        "PK": {"name": "Pakistan",    "blocked": True,  "attacks": 941},
        "CN": {"name": "China",       "blocked": True,  "attacks": 728},
        "KP": {"name": "North Korea", "blocked": True,  "attacks": 312},
        "IR": {"name": "Iran",        "blocked": True,  "attacks": 187},
        "RU": {"name": "Russia",      "blocked": False, "attacks": 94},
        "BD": {"name": "Bangladesh",  "blocked": False, "attacks": 43},
    }

    # Sample IP ranges for demo (in production: use MaxMind GeoLite2 database)
    IP_COUNTRY_MAP = {
        "185.220.": "PK",  "103.255.": "PK", "103.21.":  "PK",
        "61.135.":  "CN",  "202.96.":  "CN", "121.14.":  "CN",
        "91.108.":  "RU",  "5.188.":   "KP", "185.12.":  "IR",
        "10.":      "IN",  "192.168.": "IN", "172.16.":  "IN",
    }

    def __init__(self):
        self._countries = dict(self.BLOCKED_BY_DEFAULT)

    def lookup_country(self, ip: str) -> str:
        """
        Look up country for an IP.
        Production: replace with geoip2.database.Reader('GeoLite2-Country.mmdb')
        """
        for prefix, code in self.IP_COUNTRY_MAP.items():
            if ip.startswith(prefix):
                return code
        # Default unknown foreign IPs
        if not any(ip.startswith(p) for p in ["10.", "192.168.", "172."]):
            return "XX"   # Unknown foreign
        return "IN"

    def is_blocked(self, ip: str) -> bool:
        country = self.lookup_country(ip)
        return self._countries.get(country, {}).get("blocked", False)

    def toggle(self, country_code: str, block: bool):
        code = country_code.upper()
        if code in self._countries:
            self._countries[code]["blocked"] = block
        else:
            self._countries[code] = {"name": code, "blocked": block, "attacks": 0}

    def get_blocked_list(self) -> list:
        return [
            {"code": code, **info}
            for code, info in self._countries.items()
        ]
