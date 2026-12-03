
from collections import Counter
from sklearn.ensemble import IsolationForest


def detect_ml_anomalies(events):
    failed_counts = Counter(
        event["ip_address"]
        for event in events
        if event["event_type"] == "LOGIN_FAILED"
    )

    features = []

    for event in events:
        hour = event["timestamp"].hour
        failed = 1 if event["event_type"] == "LOGIN_FAILED" else 0
        ip_failures = failed_counts[event["ip_address"]]

        features.append([hour, failed, ip_failures])

    if len(features) < 5:
        return []

    model = IsolationForest(
        contamination=0.2,
        random_state=42
    )

    predictions = model.fit_predict(features)

    alerts = []

    for event, prediction in zip(events, predictions):
        if prediction == -1:
            alerts.append({
                "username": event["username"],
                "ip_address": event["ip_address"],
                "timestamp": event["timestamp"],
                "reason": "Unusual event pattern identified by ML"
            })

    return alerts
