
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, HTTPException

from modules.log_parser import read_logs
from modules.anomaly_detector import detect_anomalies
from modules.ml_detector import detect_ml_anomalies
from modules.evidence_integrity import generate_hash


app = FastAPI(
    title="Trace X API",
    description="AI-Powered Log Forensics and Anomaly Detection System",
    version="1.0"
)

UPLOAD_DIR = Path("data/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = UPLOAD_DIR / "uploaded.log"

events = []
rule_alerts = []
ml_alerts = []


# API 1: Upload log file
@app.post("/upload-logs")
async def upload_logs(file: UploadFile = File(...)):
    global events, rule_alerts, ml_alerts

    if not file.filename.lower().endswith((".log", ".txt")):
        raise HTTPException(
            status_code=400,
            detail="Only .log and .txt files are accepted"
        )

    content = await file.read()

    if not content:
        raise HTTPException(status_code=400, detail="File is empty")

    LOG_FILE.write_bytes(content)

    events = []
    rule_alerts = []
    ml_alerts = []

    return {
        "message": "Log file uploaded successfully",
        "filename": file.filename,
        "size_bytes": len(content)
    }


# API 2: Parse uploaded logs
@app.post("/parse-logs")
def parse_logs():
    global events

    if not LOG_FILE.exists():
        raise HTTPException(status_code=404, detail="Upload a log file first")

    try:
        events = read_logs(str(LOG_FILE))
    except Exception as error:
        raise HTTPException(status_code=400, detail=str(error))

    return {
        "message": "Logs parsed successfully",
        "total_events": len(events)
    }


# API 3: Get chronological timeline
@app.get("/timeline")
def get_timeline():
    if not events:
        raise HTTPException(status_code=404, detail="Parse logs first")

    timeline = sorted(events, key=lambda event: event["timestamp"])

    return [
        {
            **event,
            "timestamp": event["timestamp"].isoformat()
        }
        for event in timeline
    ]


# API 4: Detect anomalies
@app.post("/detect-anomalies")
def detect_anomalies_api():
    global rule_alerts, ml_alerts

    if not events:
        raise HTTPException(status_code=404, detail="Parse logs first")

    rule_alerts = detect_anomalies(events)
    ml_alerts = detect_ml_anomalies(events)

    return {
        "rule_based_alerts": rule_alerts,
        "ml_anomalies": [
            {
                **alert,
                "timestamp": alert["timestamp"].isoformat()
            }
            for alert in ml_alerts
        ],
        "total_rule_alerts": len(rule_alerts),
        "total_ml_anomalies": len(ml_alerts)
    }


# API 5: Generate investigation report
@app.get("/generate-report")
def generate_report():
    if not events:
        raise HTTPException(status_code=404, detail="Parse logs first")

    evidence_hash = generate_hash(str(LOG_FILE))

    return {
        "project": "Trace X",
        "report_type": "Log Forensics Investigation",
        "total_events": len(events),
        "rule_based_alerts": len(rule_alerts),
        "ml_anomalies": len(ml_alerts),
        "evidence_sha256": evidence_hash,
        "timeline": [
            {
                **event,
                "timestamp": event["timestamp"].isoformat()
            }
            for event in sorted(
                events,
                key=lambda event: event["timestamp"]
            )
        ],
        "rule_alert_details": rule_alerts
    }
