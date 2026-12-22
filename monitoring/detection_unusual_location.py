
from datetime import datetime, timedelta


def detect_unusual_location(
    events,
    baseline_days=7,
    detection_window_hours=24,
    reference_time=None,
):
    """
    Detect successful logins from locations not previously
    observed for the same user during the historical baseline.
    """

    if baseline_days <= 0 or detection_window_hours <= 0:
        raise ValueError("Time windows must be greater than zero.")

    if not events:
        return []

    timestamps = [
        datetime.fromisoformat(event["timestamp"])
        for event in events
    ]

    if reference_time is None:
        reference_time = max(timestamps)
    elif isinstance(reference_time, str):
        reference_time = datetime.fromisoformat(reference_time)

    if reference_time.tzinfo is None:
        raise ValueError("Reference time must include a timezone.")

    detection_start = (
        reference_time - timedelta(hours=detection_window_hours)
    )

    baseline_start = (
        detection_start - timedelta(days=baseline_days)
    )

    # Build historical known locations for each user.
    known_locations = {}

    for event in events:
        event_time = datetime.fromisoformat(event["timestamp"])

        if (
            event["event_type"] == "LOGIN_SUCCESS"
            and baseline_start <= event_time < detection_start
        ):
            username = event["username"]

            known_locations.setdefault(username, set()).add(
                event["location"]
            )

    # Identify successful logins from new locations.
    detections = []

    for event in events:
        event_time = datetime.fromisoformat(event["timestamp"])

        if (
            event["event_type"] != "LOGIN_SUCCESS"
            or not detection_start <= event_time <= reference_time
        ):
            continue

        username = event["username"]
        location = event["location"]

        # Skip users without historical login activity.
        if username not in known_locations:
            continue

        if location not in known_locations[username]:
            detections.append({
                "username": username,
                "location": location,
                "source_ip": event["source_ip"],
                "timestamp": event["timestamp"],
                "event_id": event["event_id"],
            })

    return detections
