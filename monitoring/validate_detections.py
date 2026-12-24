
import json
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from monitoring.detection import detect_brute_force_followed_by_success
from monitoring.detection_unusual_location import detect_unusual_location
from monitoring.detection_privilege_escalation import (
    detect_privilege_escalation,
)

from monitoring.detection_password_spraying import (
    detect_password_spraying,
)



EVENTS_FILE = PROJECT_ROOT / "monitoring" / "sample-data" / "security_events.json"


# Expected results for the current deterministic sample dataset.
EXPECTED_EVENTS = 100
EXPECTED_UNIQUE_IDS = 100
EXPECTED_BRUTE_FORCE = 4
EXPECTED_UNUSUAL_LOCATIONS = 9
EXPECTED_PRIVILEGE_ESCALATIONS = 6
EXPECTED_PASSWORD_SPRAYING = 1


def validate():
    print("SentinelOps Detection Validation")
    print("=" * 40)

    # Load synthetic events.
    with EVENTS_FILE.open("r", encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list) or not events:
        raise ValueError("The event dataset must be a non-empty JSON list.")

    # Validate event IDs.
    event_ids = [event["event_id"] for event in events]
    unique_ids = len(set(event_ids))

    # Determine a fixed reference time from the dataset.
    timestamps = [
        datetime.fromisoformat(event["timestamp"])
        for event in events
    ]

    reference_time = max(timestamps)

    if reference_time.tzinfo is None:
        raise ValueError("Event timestamps must include a timezone.")

    # Execute both detection engines.
    brute_force = detect_brute_force_followed_by_success(events)

    unusual_location = detect_unusual_location(
        events,
        reference_time=reference_time,
    )

    privilege_escalations = detect_privilege_escalation(events)
    password_spraying = detect_password_spraying(events)

    print(
        f"\nPassword-spraying detections: "
        f"{len(password_spraying)}"
    )

    for detection in password_spraying:
        print(
            f"  Source IP: {detection['source_ip']}, "
            f"Targeted accounts: {detection['targeted_accounts']}, "
            f"Failed attempts: {len(detection['event_ids'])}"
        )

    # Run regression checks.
    checks = [
        ("Event count", len(events), EXPECTED_EVENTS),
        ("Unique event IDs", unique_ids, EXPECTED_UNIQUE_IDS),
        ("Brute-force detections", len(brute_force), EXPECTED_BRUTE_FORCE),
        (
            "Unusual-location detections",
            len(unusual_location),
            EXPECTED_UNUSUAL_LOCATIONS,
        ),

        (
            "Privilege escalation detections",
            len(privilege_escalations),
            EXPECTED_PRIVILEGE_ESCALATIONS,
        ),

        (
            "Password-spraying detections",
            len(password_spraying),
            EXPECTED_PASSWORD_SPRAYING,
        ),
    ]

    failures = []

    for name, actual, expected in checks:
        passed = actual == expected
        status = "PASS" if passed else "FAIL"

        print(
            f"[{status}] {name}: "
            f"{actual} (expected {expected})"
        )

        if not passed:
            failures.append(name)

    print("-" * 40)
    print(f"Reference time: {reference_time.isoformat()}")

    if failures:
        print(f"\nValidation failed: {len(failures)} check(s) failed.")
        return False

    print("\nAll detection validation checks passed.")
    return True


if __name__ == "__main__":
    try:
        success = validate()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"\nValidation error: {error}")
        sys.exit(1)

    sys.exit(0 if success else 1)
