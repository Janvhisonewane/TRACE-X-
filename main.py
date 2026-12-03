
from modules.log_parser import read_logs
from modules.anomaly_detector import detect_anomalies
from modules.ml_detector import detect_ml_anomalies
from modules.evidence_integrity import generate_hash, verify_integrity

LOG_FILE = "data/sample_logs/sample_auth.log"

print("\n========== TRACE X ==========")

# 1. Read and parse logs
logs = read_logs(LOG_FILE)

# 2. Reconstruct timeline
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

# 3. Rule-based detection
rule_alerts = detect_anomalies(timeline)

print("\n2. RULE-BASED DETECTION")
print("----------------------")

for alert in rule_alerts:
    print(alert)

# 4. Machine learning detection
ml_alerts = detect_ml_anomalies(timeline)

print("\n3. MACHINE LEARNING DETECTION")
print("----------------------------")

for alert in ml_alerts:
    print(alert)

if not ml_alerts:
    print("No ML anomalies identified.")

# 5. Evidence integrity
original_hash = generate_hash(LOG_FILE)

print("\n4. EVIDENCE INTEGRITY")
print("--------------------")
print("SHA-256:", original_hash)

if verify_integrity(LOG_FILE, original_hash):
    print("Integrity check: PASSED")
else:
    print("Integrity check: FAILED")

# 6. Summary
print("\n5. INVESTIGATION SUMMARY")
print("------------------------")
print("Total events:", len(logs))
print("Rule-based alerts:", len(rule_alerts))
print("ML anomalies:", len(ml_alerts))




