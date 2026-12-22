
import json
from datetime import datetime

import sys
from pathlib import Path

# Add the project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from monitoring.detection_unusual_location import (
    detect_unusual_location,
)

DATA_FILE = "monitoring/sample-data/security_events.json"

with open(DATA_FILE, "r", encoding="utf-8") as file:
    events = json.load(file)

# Use the fixed reference time from the generated dataset.
reference_time = max(
    datetime.fromisoformat(event["timestamp"])
    for event in events
)

detections = detect_unusual_location(
    events,
    reference_time=reference_time,
)

print(f"Total events analysed: {len(events)}")
print(f"Reference time: {reference_time.isoformat()}")
print(f"Unusual-location detections: {len(detections)}")

print("\nDetection results:")

for detection in detections:
    print(
        f"User: {detection['username']} | "
        f"Location: {detection['location']} | "
        f"IP: {detection['source_ip']} | "
        f"Time: {detection['timestamp']}"
    )
