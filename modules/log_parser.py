
from datetime import datetime


def read_logs(file_path):
    events = []

    with open(file_path, "r") as file:
        for line in file:
            parts = line.strip().split()

            if len(parts) != 5:
                continue

            date = parts[0]
            time = parts[1]
            event_type = parts[2]
            username = parts[3].replace("user=", "")
            ip_address = parts[4].replace("ip=", "")

            timestamp = datetime.strptime(
                date + " " + time,
                "%Y-%m-%d %H:%M:%S"
            )

            event = {
                "timestamp": timestamp,
                "event_type": event_type,
                "username": username,
                "ip_address": ip_address
            }

            events.append(event)

    return events
