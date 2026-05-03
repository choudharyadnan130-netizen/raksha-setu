"""
RakshaSetu — Alert Manager
Sends push notifications to security officers.
In production: uses Firebase Cloud Messaging.
"""

from datetime import datetime


class AlertManager:

    def __init__(self):
        self._alert_log: list[dict] = []

    def notify_officer(self, event, score: int, reason: str):
        """
        Send push notification to security officer.
        Production: POST to Firebase Cloud Messaging API with officer's FCM token.
        """
        alert = {
            "id":        f"alert-{int(datetime.now().timestamp()*1000)}",
            "ip":        event.ip,
            "country":   event.country or "Unknown",
            "sector":    event.sector,
            "score":     score,
            "reason":    reason,
            "timestamp": datetime.now().isoformat(),
            "level":     self._level(score),
        }
        self._alert_log.append(alert)

        # Production FCM call (replace with real token + API key):
        # import httpx
        # httpx.post("https://fcm.googleapis.com/fcm/send", json={
        #     "to": OFFICER_FCM_TOKEN,
        #     "notification": {
        #         "title": f"CRITICAL: {event.sector}",
        #         "body":  f"IP {event.ip} | Risk {score}/100 | {reason}"
        #     },
        #     "data": {"ip": event.ip, "sector": event.sector, "score": str(score)}
        # }, headers={"Authorization": f"key={FCM_SERVER_KEY}"})

        print(f"[ALERT] {alert['level']} | {event.sector} | IP:{event.ip} | Score:{score}")

    def get_log(self) -> list:
        return list(reversed(self._alert_log[-100:]))

    def _level(self, score: int) -> str:
        if score >= 90: return "CRITICAL"
        if score >= 70: return "HIGH"
        if score >= 50: return "MEDIUM"
        return "LOW"
