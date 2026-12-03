
from collections import Counter


def detect_anomalies(events):
    alerts = []

    failed_logins = Counter(
        (event["username"], event["ip_address"])
        for event in events
        if event["event_type"] == "LOGIN_FAILED"
    )

    for (username, ip), count in failed_logins.items():
        if count >= 3:
            alerts.append({
                "type": "Repeated Login Failures",
                "username": username,
                "ip_address": ip,
                "count": count,
                "severity": "High"
            })

    return alerts
