
from modules.log_parser import read_logs
from modules.anomaly_detector import detect_anomalies

print("\n========== TRACE X ==========")

# Read log records
logs = read_logs("data/sample_logs/sample_auth.log")

# Reconstruct chronological timeline
timeline = sorted(logs, key=lambda event: event["timestamp"])

print("\n1. EVENT TIMELINE")
print("-----------------")

for event in timeline:
    print(
        event["timestamp"],
        "|", event["event_type"],
        "| User:", event["username"],
        "| IP:", event["ip_address"]
    )

# Detect suspicious patterns
alerts = detect_anomalies(timeline)

print("\n2. ANOMALY DETECTION")
print("--------------------")

if alerts:
    for alert in alerts:
        print(
            "ALERT:", alert["type"],
            "| User:", alert["username"],
            "| IP:", alert["ip_address"],
            "| Attempts:", alert["count"],
            "| Severity:", alert["severity"]
        )
else:
    print("No suspicious patterns detected.")

print("\nTotal events:", len(logs))
print("Total alerts:", len(alerts))



